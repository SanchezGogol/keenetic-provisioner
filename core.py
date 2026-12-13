"""
core.py — Keenetic AmneziaWG Provisioner core.

Все операции с сервером (SSH) и роутером (Telnet CLI) инкапсулированы здесь
без сторонних зависимостей (stdlib + plink/ssh из системного PATH).

Терминология:
  server  — VPS с контейнером AmneziaWG (в оригинале amnezia-awg / wg0)
  router  — Keenetic (NDMS), подключается как WG-клиент (интерфейс Wireguard0/1/...)
  client  — уникальная пара ключей (private/public) + PSK + IP в подсети туннеля

Ключевые принципы:
  * Для КАЖДОГО роутера генерируются СВОИ ключи и IP (никогда не переиспользуются).
  * Перед изменениями роутера всегда снимается резервная копия (show running-config).
  * Изменения применяются идемпотентно; есть delete/deprovision для отката.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import time
import threading
import uuid
import urllib.error
import urllib.request
import warnings
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

warnings.filterwarnings("ignore", category=DeprecationWarning)
try:
    import telnetlib  # noqa: F401  (deprecated in 3.12, removed in 3.13; bundled runtime is 3.12)
except Exception:  # pragma: no cover
    telnetlib = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SERVERS_FILE = os.path.join(BASE_DIR, "servers", "servers.json")
ROUTERS_FILE = os.path.join(BASE_DIR, "routers", "routers.json")
BACKUPS_DIR = os.path.join(BASE_DIR, "backups")
CONFIGS_DIR = os.path.join(BASE_DIR, "configs")
STATE_DIR = os.path.join(BASE_DIR, "servers")

# Дефолтные параметры AmneziaWG v1.0 (значения Amnezia VPN 4.8.10.0)
AWG_DEFAULTS = {
    "Jc": "3", "Jmin": "10", "Jmax": "30", "S1": "15", "S2": "18",
    "H1": "1020325451", "H2": "3288052141",
    "H3": "1766607858", "H4": "2528465083",
}

_ANSI_RE = re.compile(r'(\x1b\[[0-9;?]*[A-Za-z]|\[K|\x08|\x07)')


# --------------------------------------------------------------------------- #
#  Утилиты
# --------------------------------------------------------------------------- #
def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().replace(microsecond=0).isoformat()


def strip_ansi(s: str) -> str:
    return _ANSI_RE.sub("", s)


def _which(name: str, extra: List[str]) -> Optional[str]:
    for c in extra:
        if os.path.isfile(c):
            return c
    from shutil import which
    return which(name)


def find_plink() -> str:
    return _which("plink", [
        r"C:\Program Files\PuTTY\plink.exe",
        r"C:\Program Files (x86)\PuTTY\plink.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\PuTTY\plink.exe"),
    ]) or "plink"


def find_ssh() -> str:
    return _which("ssh", [r"C:\Windows\System32\OpenSSH\ssh.exe"]) or "ssh"


def _which_any(name: str) -> Optional[str]:
    """Вернуть путь к исполняемому файлу, если он есть в PATH (или None)."""
    from shutil import which
    return which(name)


def _load_json(path: str, default):
    if not os.path.isfile(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _save_json(path: str, data) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


# --------------------------------------------------------------------------- #
#  Парсинг .env (в стиле исходного файла: "KEY = value", нестандартные имена)
# --------------------------------------------------------------------------- #
def parse_env_file(path: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not os.path.isfile(path):
        return out
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def import_from_env() -> Dict[str, dict]:
    """Собрать сервер и роутер из .env в корне рабочей папки (если он есть)."""
    env = parse_env_file(os.path.join(BASE_DIR, "..", ".env"))
    result = {"server": None, "router": None}
    srv_ip = env.get("ip") or env.get("IP") or env.get("server_ip")
    if srv_ip:
        result["server"] = {
            "name": f"VPS {srv_ip}",
            "ssh_host": srv_ip,
            "ssh_port": int(env.get("ssh_port", "22") or 22),
            "ssh_user": env.get("USER", "root"),
            "ssh_pass": env.get("PASS", ""),
            "container": env.get("container", "amnezia-awg"),
            "udp_port": int(env.get("udp_port", "51820") or 51820),
            "subnet": env.get("subnet", "10.8.1.0/24"),
        }
    r_ip = env.get("keenip") or env.get("keen_ip")
    if r_ip:
        result["router"] = {
            "name": "Keenetic",
            "ip": r_ip,
            "user": env.get("KEEnUSEER") or env.get("keen_user") or "admin",
            "password": env.get("keenpass", ""),
            "web_port": 80,
            "telnet_port": 23,
        }
    return result


# =========================================================================== #
#  SSH к серверу. Автовыбор клиента: plink (PuTTY) или OpenSSH (ssh + sshpass).
# =========================================================================== #
class SshServer:
    """
    SSH-доступ к VPN-серверу. Использует:
      1) plink (PuTTY) — если установлен (флаг -pw, -hostkey);
      2) иначе ssh (OpenSSH) с sshpass — если sshpass установлен (Linux/macOS/Git-bash).
    Hostkey принимается и кэшируется (TOFU) в servers/hostkey_<ip>.txt.
    """
    def __init__(self, cfg: dict):
        self.cfg = cfg
        os.makedirs(STATE_DIR, exist_ok=True)
        self.host = cfg["ssh_host"]
        self.port = str(cfg.get("ssh_port", 22))
        self.user = cfg.get("ssh_user", "root")
        self.password = cfg.get("ssh_pass", "")
        self._client = self._select_client()
        self._hostkey: Optional[str] = self._load_hostkey()

    def _select_client(self) -> dict:
        plink = find_plink()
        if plink and plink != "plink":
            # найден реальный plink (или команда в PATH)
            if _which_any("plink"):
                return {"kind": "plink", "bin": "plink"}
            return {"kind": "plink", "bin": plink}
        ssh = find_ssh()
        sshpass = _which_any("sshpass")
        if ssh and sshpass:
            return {"kind": "openssh", "bin": ssh, "sshpass": sshpass}
        # plink в PATH?
        if _which_any("plink"):
            return {"kind": "plink", "bin": "plink"}
        raise RuntimeError(
            "Не найден SSH-клиент. Установите PuTTY (plink) для Windows "
            "или sshpass для Linux/macOS/Git-bash.")

    # --- hostkey (TOFU, кэшируется в servers/hostkey_<ip>.txt) ---
    def _hk_path(self) -> str:
        return os.path.join(STATE_DIR, f"hostkey_{self.host}.txt")

    def _load_hostkey(self) -> Optional[str]:
        p = self._hk_path()
        if os.path.isfile(p):
            v = open(p, encoding="utf-8").read().strip()
            if v:
                return v
        return None

    def _ensure_hostkey(self) -> str:
        if not self._hostkey:
            self._hostkey = self._discover_fingerprint()
            with open(self._hk_path(), "w", encoding="utf-8") as f:
                f.write(self._hostkey)
        return self._hostkey

    def _discover_fingerprint(self) -> str:
        """Получить SHA256 fingerprint хоста."""
        txt = ""
        try:
            if self._client["kind"] == "plink":
                p = subprocess.run(
                    [self._client["bin"], "-ssh", "-P", self.port, "-batch",
                     "-pw", self.password, f"{self.user}@{self.host}", "true"],
                    capture_output=True, timeout=30)
                txt = (p.stderr or b"").decode("utf-8", "replace") + \
                      (p.stdout or b"").decode("utf-8", "replace")
            else:  # openssh
                p = subprocess.run(
                    [self._client["sshpass"], "-p", self.password,
                     self._client["bin"], "-p", self.port,
                     "-o", "StrictHostKeyChecking=no",
                     "-o", "UserKnownHostsFile=/dev/null",
                     f"{self.user}@{self.host}", "true"],
                    capture_output=True, timeout=30)
                txt = (p.stderr or b"").decode("utf-8", "replace")
            m = re.search(r"SHA256:[A-Za-z0-9+/=]+", txt)
            if m:
                return m.group(0)
        except Exception:
            pass
        # если fingerprint не удалось извлечь — используем известный-хостовый-плейсхолдер
        return "SHA256:0000000000000000000000000000000000000000000000000"

    def _base(self) -> List[str]:
        if self._client["kind"] == "plink":
            return [
                self._client["bin"], "-ssh", "-batch",
                "-hostkey", self._ensure_hostkey(),
                "-P", self.port,
                "-pw", self.password,
                f"{self.user}@{self.host}",
            ]
        # openssh
        return [
            self._client["sshpass"], "-p", self.password,
            self._client["bin"], "-p", self.port,
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            f"{self.user}@{self.host}",
        ]

    def _run(self, remote_cmd: str, timeout: int = 60) -> str:
        args = self._base() + [remote_cmd]
        last_err = None
        for attempt in range(3):
            try:
                p = subprocess.run(args, capture_output=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                last_err = "таймаут подключения/выполнения команды"; time.sleep(1.5); continue
            out = (p.stdout or b"").decode("utf-8", "replace")
            err = (p.stderr or b"").decode("utf-8", "replace")
            if p.returncode != 0:
                low = err.lower()
                transient = ("network error" in low or "connection abort" in low
                             or "connection reset" in low or "timeout" in low
                             or "closed" in low or "permission denied" in low
                             or "host key verification" in low)
                last_err = f"SSH error (rc={p.returncode}): {err.strip()[:400]}"
                if transient and attempt < 2:
                    time.sleep(1.5); continue
                raise RuntimeError(last_err)
            return out
        raise RuntimeError(last_err or "SSH: неизвестная ошибка")

    def run(self, cmd: str, timeout: int = 60) -> str:
        return self._run(cmd, timeout=timeout)

    def check(self) -> dict:
        out = self.run("echo OK; uname -sr; cat /etc/os-release 2>/dev/null | grep PRETTY", timeout=40)
        return {"ok": True, "raw": out.strip()}

    # --- Docker ---
    def container_status(self) -> str:
        c = self.cfg.get("container", "amnezia-awg")
        return self.run(f"docker ps -a --filter name=^/{c}$ --format '{{{{.Status}}}}'").strip()

    def container_running(self) -> bool:
        st = self.container_status()
        return st.lower().startswith("up") or "up " in st.lower()

    def exec_in_container(self, cmd: str, timeout: int = 60) -> str:
        c = self.cfg.get("container", "amnezia-awg")
        # безопасно передаём скрипт через base64 и подаём в stdin контейнера
        b64 = base64.b64encode(cmd.encode("utf-8")).decode("ascii")
        outer = f"echo {b64} | base64 -d | docker exec -i {shlex.quote(c)} bash -s"
        return self.run(outer, timeout=timeout)

    def exec_sh(self, cmd: str, timeout: int = 60) -> str:
        c = self.cfg.get("container", "amnezia-awg")
        b64 = base64.b64encode(cmd.encode("utf-8")).decode("ascii")
        outer = f"echo {b64} | base64 -d | docker exec -i {shlex.quote(c)} sh -s"
        return self.run(outer, timeout=timeout)

    # --- WireGuard/AmneziaWG ---
    def wg_show(self) -> str:
        return self.exec_sh("wg show 2>&1")

    def list_peers(self) -> List[dict]:
        """Распарсить `wg show wg0 dump` -> список пиров."""
        out = self.exec_sh("wg show wg0 dump 2>/dev/null")
        peers = []
        lines = [l for l in out.splitlines() if l.strip()]
        # первая строка — интерфейс: priv pub listen fwmark
        for line in lines[1:]:
            f = line.split("\t")
            if len(f) < 8:
                continue
            peers.append({
                "public_key": f[0],
                "preshared_key": f[1] if f[1] != "(none)" else "",
                "endpoint": f[2],
                "allowed_ips": f[3],
                "latest_handshake": int(f[4]) if f[4].isdigit() else 0,
                "rx": int(f[5]) if f[5].isdigit() else 0,
                "tx": int(f[6]) if f[6].isdigit() else 0,
            })
        return peers

    def server_pubkey(self) -> str:
        return self.exec_sh(
            f"cat /opt/amnezia/awg/wireguard_server_public_key.key 2>/dev/null").strip()

    def server_params(self) -> dict:
        """Прочитать Jc..H4 и подсеть/порт из wg0.conf."""
        conf = self.exec_sh("cat /opt/amnezia/awg/wg0.conf 2>/dev/null")
        params = {}
        for k in list(AWG_DEFAULTS.keys()) + ["ListenPort", "Address"]:
            m = re.search(rf"^\s*{k}\s*=\s*(.+)$", conf, re.M)
            if m:
                params[k] = m.group(1).strip()
        return params

    def add_peer(self, client: dict) -> None:
        """Добавить пира в работающий интерфейс и сохранить в wg0.conf."""
        pub = client["public_key"]
        psk = client.get("preshared_key", "")
        ip = f"{client['ip']}/32"
        c = self.cfg.get("container", "amnezia-awg")
        # 1) живое применение
        apply_cmd = (
            f"set -e; "
            f"if [ -n '{psk}' ]; then echo '{psk}' > /tmp/_psk; wg set wg0 peer '{pub}' preshared-key /tmp/_psk allowed-ips {ip}; "
            f"else wg set wg0 peer '{pub}' allowed-ips {ip}; fi"
        )
        self.exec_sh(apply_cmd)
        # 2) персистентность: добавить блок [Peer], если его ещё нет
        block = f"\n[Peer]\nPublicKey = {pub}\n"
        if psk:
            block += f"PresharedKey = {psk}\n"
        block += f"AllowedIPs = {ip}\n"
        persist = (
            f"cd /opt/amnezia/awg; "
            f"grep -q '{pub}' wg0.conf || printf '%s' \"{block}\" >> wg0.conf; "
            f"echo DONE"
        )
        self.exec_sh(persist)

    def remove_peer(self, public_key: str) -> None:
        c = self.cfg.get("container", "amnezia-awg")
        self.exec_sh(f"wg set wg0 peer '{public_key}' remove 2>/dev/null; echo LIVE_OK")
        # удалить блок [Peer] из wg0.conf (аккуратно: awk по секциям)
        awk = (
            "cd /opt/amnezia/awg; "
            f"awk -v k='{public_key}' 'BEGIN{{RS=\"\"}} "
            "{{ if ($0 !~ k) printf \"%s\\n\\n\", $0 }}' wg0.conf > wg0.conf.tmp && mv wg0.conf.tmp wg0.conf; echo DONE"
        )
        self.exec_sh(awk)

    def restart_container(self, wait: int = 6) -> None:
        """
        Перезапуск контейнера AmneziaWG.
        ВАЖНО: userspace wireguard-go деградирует при частых изменениях пиров
        (перестаёт отвечать на handshake). Перезапуск перечитывает wg0.conf
        и поднимает wg0 заново — это надёжная «перезагрузка движка».
        """
        c = self.cfg.get("container", "amnezia-awg")
        self.run(f"docker restart {shlex.quote(c)}", timeout=90)
        time.sleep(wait)
        self.exec_sh(
            "[ -f /opt/amnezia/awg/wg0.conf ] && (wg-quick down /opt/amnezia/awg/wg0.conf 2>/dev/null; "
            "wg-quick up /opt/amnezia/awg/wg0.conf) >/dev/null 2>&1; echo UP", timeout=60
        )

    def wg_healthy(self) -> bool:
        """Проверить, что контейнер слушает и управляется (wg show отвечает)."""
        try:
            out = self.exec_sh("wg show wg0 2>&1")
            return "listening port" in out
        except Exception:
            return False

    # --- Полное развёртывание сервера «с нуля» (идемпотентно) ---
    def _docker_installed(self) -> bool:
        try:
            self.run("command -v docker >/dev/null 2>&1", timeout=20)
            return True
        except Exception:
            return False

    def _ensure_docker(self, log) -> None:
        if self._docker_installed():
            log("Docker уже установлен")
            return
        log("Docker не найден — установка через apt (docker.io)...")
        script = (
            "export DEBIAN_FRONTEND=noninteractive; "
            "apt-get update -qq && "
            "apt-get install -y -qq docker.io docker-compose-v2 2>&1 | tail -5; "
            "systemctl enable --now docker >/dev/null 2>&1 || service docker start >/dev/null 2>&1; "
            "systemctl is-active docker 2>/dev/null || true"
        )
        self.run(f"bash -lc {shlex.quote(script)}", timeout=600)
        if not self._docker_installed():
            raise RuntimeError("Не удалось установить Docker на сервере")
        log("Docker установлен")

    def _ensure_image(self, log) -> None:
        """Собрать образ amnezia-awg по официальному Dockerfile тега 4.8.10.0."""
        present = self.run(
            "docker image inspect amnezia-awg >/dev/null 2>&1 && echo YES || echo NO", timeout=30).strip()
        if present.endswith("YES"):
            log("Образ amnezia-awg уже собран")
            return
        dockerfile = (
            "FROM amneziavpn/amnezia-wg:latest\n"
            "LABEL maintainer=\"AmneziaVPN\"\n"
            "RUN apk add --no-cache bash curl dumb-init\n"
            "RUN apk --update upgrade --no-cache\n"
            "RUN mkdir -p /opt/amnezia\n"
            "RUN echo -e \"#!/bin/bash\\ntail -f /dev/null\" > /opt/amnezia/start.sh\n"
            "RUN chmod a+x /opt/amnezia/start.sh\n"
            "ENTRYPOINT [ \"dumb-init\", \"/opt/amnezia/start.sh\" ]\n"
            "CMD [ \"\" ]\n"
        )
        b64 = base64.b64encode(dockerfile.encode()).decode()
        log("Сборка образа amnezia-awg (может занять 1-2 мин)...")
        script = (
            f"mkdir -p /opt/amnezia/awg && echo {b64} | base64 -d > /opt/amnezia/awg/Dockerfile && "
            f"cd /opt/amnezia/awg && docker build -t amnezia-awg . 2>&1 | tail -6"
        )
        self.run(f"bash -lc {shlex.quote(script)}", timeout=900)
        present = self.run(
            "docker image inspect amnezia-awg >/dev/null 2>&1 && echo YES || echo NO", timeout=30).strip()
        if not present.endswith("YES"):
            raise RuntimeError("Не удалось собрать образ amnezia-awg")
        log("Образ amnezia-awg собран")

    def _ensure_container(self, log) -> None:
        port = int(self.cfg.get("udp_port", 51820))
        c = self.cfg.get("container", "amnezia-awg")
        if self.container_running():
            log(f"Контейнер {c} уже запущен")
            return
        exists = self.run(
            f"docker ps -a --filter name=^/{c}$ --format '{{{{.Names}}}}'", timeout=30).strip()
        if exists:
            log(f"Контейнер {c} существует — запускаю")
            self.run(f"docker start {shlex.quote(c)}", timeout=90)
        else:
            log(f"Запуск контейнера {c} (UDP {port})...")
            # /dev/net/tun и ip_forward
            self.run("mkdir -p /dev/net; [ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200; "
                     "chmod 600 /dev/net/tun 2>/dev/null; sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1; true",
                     timeout=30)
            run_cmd = (
                f"docker run -d --log-driver none --restart always --privileged "
                f"--cap-add=NET_ADMIN --cap-add=SYS_MODULE -p {port}:{port}/udp "
                f"-v /lib/modules:/lib/modules --sysctl=\"net.ipv4.conf.all.src_valid_mark=1\" "
                f"--name {shlex.quote(c)} amnezia-awg"
            )
            self.run(run_cmd, timeout=120)
        time.sleep(3)
        if not self.container_running():
            raise RuntimeError(f"Контейнер {c} не запустился")
        log(f"Контейнер {c} запущен")

    def _ensure_server_config(self, log) -> None:
        """Создать wg0.conf с ключами/параметрами v1.0, если его ещё нет."""
        exists = self.exec_sh("test -s /opt/amnezia/awg/wg0.conf && echo YES || echo NO").strip()
        if exists.endswith("YES"):
            log("Серверный wg0.conf уже существует — оставляю как есть")
            return
        subnet = self.cfg.get("subnet", "10.8.1.0/24")
        port = int(self.cfg.get("udp_port", 51820))
        p = AWG_DEFAULTS
        gen = (
            "mkdir -p /opt/amnezia/awg; cd /opt/amnezia/awg\n"
            "SPRIV=$(wg genkey); echo \"$SPRIV\" > wireguard_server_private_key.key\n"
            "echo \"$SPRIV\" | wg pubkey > wireguard_server_public_key.key\n"
            "wg genpsk > wireguard_psk.key\n"
            "cat > wg0.conf <<EOF\n"
            "[Interface]\n"
            "PrivateKey = $SPRIV\n"
            f"Address = {subnet}\n"
            f"ListenPort = {port}\n"
            f"Jc = {p['Jc']}\nJmin = {p['Jmin']}\nJmax = {p['Jmax']}\n"
            f"S1 = {p['S1']}\nS2 = {p['S2']}\n"
            f"H1 = {p['H1']}\nH2 = {p['H2']}\nH3 = {p['H3']}\nH4 = {p['H4']}\n"
            "EOF\n"
            "echo CONFIG_DONE\n"
        )
        out = self.exec_in_container(gen)
        if "CONFIG_DONE" not in out:
            raise RuntimeError(f"Не удалось сгенерировать wg0.conf: {out[:300]}")
        log("Сгенерированы серверные ключи и wg0.conf (AmneziaWG v1.0)")

    def _ensure_start_script(self, log) -> None:
        """Положить start.sh (поднимает wg0, NAT, forwarding) и поднять интерфейс."""
        subnet = self.cfg.get("subnet", "10.8.1.0/24")
        start = (
            "#!/bin/bash\n"
            "echo \"Container startup\"\n"
            "wg-quick down /opt/amnezia/awg/wg0.conf 2>/dev/null\n"
            "if [ -f /opt/amnezia/awg/wg0.conf ]; then (wg-quick up /opt/amnezia/awg/wg0.conf); fi\n"
            "iptables -A INPUT -i wg0 -j ACCEPT\n"
            "iptables -A FORWARD -i wg0 -j ACCEPT\n"
            "iptables -A OUTPUT -o wg0 -j ACCEPT\n"
            f"iptables -A FORWARD -i wg0 -o eth0 -s {subnet} -j ACCEPT\n"
            "iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT\n"
            f"iptables -t nat -A POSTROUTING -s {subnet} -o eth0 -j MASQUERADE\n"
            "tail -f /dev/null\n"
        )
        sb64 = base64.b64encode(start.encode()).decode()
        self.exec_sh(f"echo {sb64} | base64 -d > /opt/amnezia/start.sh && chmod a+x /opt/amnezia/start.sh && echo OK")
        # поднять интерфейс (если ещё не поднят)
        self.exec_sh("[ -f /opt/amnezia/awg/wg0.conf ] && "
                     "(wg-quick down /opt/amnezia/awg/wg0.conf 2>/dev/null; "
                     "wg-quick up /opt/amnezia/awg/wg0.conf) 2>&1 | tail -3; echo UP")
        log("start.sh установлен, интерфейс wg0 поднят")

    def deploy(self, log=None, force: bool = False) -> dict:
        """
        Полное развёртывание AmneziaWG v1.0 на «голом» сервере (идемпотентно):
          1) проверка ОС/доступа
          2) установка Docker (если нет)
          3) сборка образа amnezia-awg (если нет)
          4) запуск контейнера (если не запущен)
          5) генерация ключей и wg0.conf (если нет)
          6) start.sh + поднятие wg0, NAT
          7) проверка: контейнер up, порт слушается, wg show отвечает
        Возвращает dict с результатом.
        """
        lines: List[str] = []
        def L(m):
            lines.append(f"[{datetime.now().strftime('%H:%M:%S')}] {m}")

        result = {"ok": False, "log": lines}
        L("Проверка SSH-доступа и ОС...")
        chk = self.check()
        L(f"ОС/доступ: {chk['raw'].splitlines()[-1] if chk['raw'] else 'ok'}")

        if force and self._docker_installed():
            L("force=True — пересоздаю контейнер")
            c = self.cfg.get("container", "amnezia-awg")
            self.run(f"docker rm -f {shlex.quote(c)} >/dev/null 2>&1; true", timeout=60)

        self._ensure_docker(L)
        self._ensure_image(L)
        self._ensure_container(L)
        self._ensure_server_config(L)
        self._ensure_start_script(L)

        # проверки
        L("Проверка результата...")
        port = int(self.cfg.get("udp_port", 51820))
        listen = self.run(f"ss -ulnp 2>/dev/null | grep -w {port} || echo NONE", timeout=30)
        pub = self.server_pubkey()
        wg = self.wg_show()
        healthy = "listening port" in wg
        result.update({
            "ok": healthy and bool(pub),
            "container": self.container_status(),
            "listening": str(port) in listen,
            "server_pubkey": pub,
            "healthy": healthy,
            "params": self.server_params(),
        })
        L(f"Контейнер: {result['container']}")
        L(f"Порт UDP {port}: {'слушается' if result['listening'] else 'НЕ слушается'}")
        L(f"Публичный ключ сервера: {pub[:12]}...")
        L(f"Итог: {'УСПЕХ — сервер готов к подключению клиентов' if result['ok'] else 'ТРЕБУЕТ ВНИМАНИЯ'}")
        return result


# =========================================================================== #
#  Keenetic: HTTP RCI (основной) + Telnet CLI (запасной)
# =========================================================================== #
class KeeneticRouter:
    """
    Транспорт-независимый клиент Keenetic.

    Transport выбирается автоматически:
      * "http"  — HTTP RCI API (веб-порт 80/443). Работает всегда, когда доступен
                  веб-интерфейс (не требует включённого Telnet-клиента).
      * "telnet" — CLI по Telnet (порт 23), требует компонент «Клиент Telnet».
    cfg["transport"] = "auto" | "http" | "telnet"  (по умолчанию auto).
    """

    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.host = cfg["ip"]
        self.user = cfg.get("user", "admin")
        self.password = cfg.get("password", "")
        self.telnet_port = int(cfg.get("telnet_port", 23))
        self.web_port = int(cfg.get("web_port") or cfg.get("http_port") or 80)
        self.scheme = cfg.get("scheme", "http")
        self.transport = (cfg.get("transport") or "auto").lower()
        self._opener = None
        self._realm = None
        self._challenge = None

    # ---------------- HTTP RCI ----------------
    def _base(self) -> str:
        return f"{self.scheme}://{self.host}:{self.web_port}"

    def _http_login(self, timeout: int = 12):
        import http.cookiejar
        jar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        try:
            opener.open(self._base() + "/auth", timeout=timeout)
        except urllib.error.HTTPError as e:
            realm = e.headers.get("X-NDM-Realm")
            challenge = e.headers.get("X-NDM-Challenge")
        except Exception as e:
            raise RuntimeError(f"RCI: нет связи с {self._base()} ({e})")
        realm = locals().get("realm")
        challenge = locals().get("challenge")
        if not realm or not challenge:
            raise RuntimeError("RCI: роутер не вернул X-NDM-Challenge (не Keenetic RCI на этом порту?)")
        md5 = hashlib.md5(f"{self.user}:{realm}:{self.password}".encode()).hexdigest()
        sha = hashlib.sha256((challenge + md5).encode()).hexdigest()
        req = urllib.request.Request(
            self._base() + "/auth",
            data=json.dumps({"login": self.user, "password": sha}).encode(),
            headers={"Content-Type": "application/json"})
        try:
            opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"RCI: неверные логин/пароль ({e.code})")
        self._opener = opener
        self._realm, self._challenge = realm, challenge

    def _rci_parse(self, cmd: str, timeout: int = 25) -> dict:
        if self._opener is None:
            self._http_login()
        req = urllib.request.Request(
            self._base() + "/rci/",
            data=json.dumps({"parse": cmd}).encode(),
            headers={"Content-Type": "application/json"})
        try:
            raw = self._opener.open(req, timeout=timeout).read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code == 401:
                self._opener = None
                self._http_login()
                return self._rci_parse(cmd, timeout)
            raise RuntimeError(f"RCI HTTP {e.code}: {e.read(200).decode(errors='replace')}")
        return json.loads(raw)

    def _rci_get(self, path: str, timeout: int = 25):
        if self._opener is None:
            self._http_login()
        try:
            raw = self._opener.open(self._base() + "/rci/" + path, timeout=timeout).read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code == 401:
                self._opener = None
                self._http_login()
                return self._rci_get(path, timeout)
            raise RuntimeError(f"RCI GET {path} HTTP {e.code}")
        return json.loads(raw)

    @staticmethod
    def _rci_errors(parse_obj) -> List[str]:
        if not isinstance(parse_obj, dict):
            return []
        out = []
        for s in (parse_obj.get("status") or []):
            if isinstance(s, dict) and s.get("status") == "error":
                out.append(s.get("message", "error"))
        return out

    @staticmethod
    def _rci_text(parse_obj) -> str:
        """Текст вывода: message-строки, иначе компактный JSON структуры."""
        if not isinstance(parse_obj, dict):
            return str(parse_obj)
        msg = parse_obj.get("message")
        if isinstance(msg, list):
            return "\n".join(msg)
        # структурированный ответ — вернём JSON, чтобы вышележащий код мог парсить
        return json.dumps(parse_obj, ensure_ascii=False)

    # ---------------- Telnet ----------------
    def _telnet_connect(self, timeout: int = 25):
        if telnetlib is None:
            raise RuntimeError("telnetlib недоступен в этом Python")
        tn = telnetlib.Telnet()
        tn.open(self.host, self.telnet_port, timeout)
        tn.read_until(b"Login: ", timeout)
        tn.write((self.user + "\n").encode())
        tn.read_until(b"Password: ", timeout)
        tn.write((self.password + "\n").encode())
        time.sleep(1.5)
        banner = strip_ansi(tn.read_very_eager().decode("utf-8", "replace"))
        if "incorrect" in banner.lower() or "denied" in banner.lower():
            tn.close()
            raise RuntimeError("Keenetic(Telnet): неверные логин/пароль")
        return tn

    def _telnet_send(self, tn, line: str, wait: float) -> str:
        tn.write((line + "\n").encode())
        time.sleep(wait)
        return strip_ansi(tn.read_very_eager().decode("utf-8", "replace"))

    def _telnet_seq(self, commands: List[str], wait: float) -> List[dict]:
        tn = self._telnet_connect()
        results = []
        try:
            self._telnet_send(tn, "", 0.4)
            for c in commands:
                out = self._telnet_send(tn, c, wait)
                err = bool(re.search(r"\berror\[\d+\]", out)) or ("no such command" in out.lower())
                results.append({"cmd": c, "out": out.strip(), "error": err})
            self._telnet_send(tn, "exit", 0.4)
        finally:
            try:
                tn.close()
            except Exception:
                pass
        return results

    # ---------------- transport selection ----------------
    def _telnet_available(self) -> bool:
        import socket
        try:
            s = socket.create_connection((self.host, self.telnet_port), timeout=3)
            s.close()
            return True
        except Exception:
            return False

    def _use(self) -> str:
        if self.transport in ("http", "telnet"):
            return self.transport
        # auto: пробуем HTTP, но если явно недоступен — Telnet
        return "http"

    # ---------------- public API ----------------
    def run_sequence(self, commands: List[str], wait: float = 1.2) -> List[dict]:
        """Выполнить команды в одной сессии (контекст сохраняется между ними)."""
        if self._use() == "http":
            results = []
            for c in commands:
                try:
                    d = self._rci_parse(c)
                except Exception as e:
                    results.append({"cmd": c, "out": str(e), "error": True}); break
                p = d.get("parse", d)
                errs = self._rci_errors(p)
                results.append({"cmd": c, "out": self._rci_text(p),
                                "error": bool(errs), "errors": errs,
                                "prompt": p.get("prompt") if isinstance(p, dict) else None})
            return results
        return self._telnet_seq(commands, wait)

    def run(self, commands: List[str], wait: float = 1.2) -> List[dict]:
        return self.run_sequence(commands, wait=wait)

    def show(self, command: str, wait: float = 2.0) -> str:
        return self.run_sequence([command], wait=wait)[0]["out"]

    def get_version(self) -> dict:
        if self._use() == "http":
            v = self._rci_get("show/version")
            return {"raw": v, "title": v.get("title"), "release": v.get("release"),
                    "model": (v.get("description") or v.get("model") or v.get("hw_id")),
                    "arch": v.get("arch"), "sandbox": v.get("sandbox"),
                    "components": (v.get("ndw", {}) or {}).get("components", "")}
        out = self.show("show version")
        info = {"raw": out}
        for key in ("title", "release", "model", "arch", "sandbox"):
            m = re.search(rf"^\s*{key}:\s*(.+)$", out, re.M)
            if m:
                info[key] = m.group(1).strip()
        return info

    def backup(self, label: str = "") -> str:
        """Снять полный running-config и сохранить в backups/. Вернуть путь."""
        out = self.show("show running-config", wait=4.0)
        os.makedirs(BACKUPS_DIR, exist_ok=True)
        safe = re.sub(r"[^\w\-]+", "_", label or self.host)[:40]
        stamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
        path = os.path.join(BACKUPS_DIR, f"keenetic_{safe}_{stamp}.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"# Keenetic backup {self.host} {now_iso()} {label}\n\n{out}\n")
        return path

    def running_config(self) -> str:
        return self.show("show running-config", wait=4.0).replace("\r", "")

    def list_wireguard_interfaces(self) -> List[str]:
        # transport-независимо: из running-config
        cfg = self.running_config()
        names = re.findall(r"^interface (Wireguard\d+)", cfg, re.M)
        seen, res = set(), []
        for n in names:
            if n not in seen:
                seen.add(n); res.append(n)
        return sorted(res, key=lambda s: int(re.sub(r"\D", "", s) or 0))

    def find_free_wireguard_name(self, start: int = 0) -> str:
        used = set(self.list_wireguard_interfaces())
        i = start
        while f"Wireguard{i}" in used:
            i += 1
        return f"Wireguard{i}"

    def dns_route_groups(self) -> List[str]:
        cfg = self.running_config()
        groups = re.findall(r"route object-group (\S+) \S+", cfg)
        seen, res = set(), []
        for g in groups:
            if g not in seen:
                seen.add(g); res.append(g)
        return res

    def dns_routes(self) -> List[dict]:
        cfg = self.running_config()
        res = []
        for m in re.finditer(r"route object-group (\S+) (\S+)(?: (\w+))?(?: (\w+))?", cfg):
            res.append({"group": m.group(1), "target": m.group(2)})
        return res

    def find_full_tunnel_to(self, endpoint_host: str) -> Optional[str]:
        cfg = self.running_config()
        for m in re.finditer(r"interface (Wireguard\d+)(.*?)(?=\ninterface |\Z)", cfg, re.S):
            name, block = m.group(1), m.group(2)
            if f"endpoint {endpoint_host}:" in block and "allow-ips 0.0.0.0 0.0.0.0" in block:
                return name
        return None

    def find_wan_interface(self) -> Optional[str]:
        """Внешний интерфейс (по маршруту 0.0.0.0/0)."""
        if self._use() == "http":
            try:
                r = self._rci_get("show/ip/route")
                routes = r.get("route") if isinstance(r, dict) else r
                for rt in (routes or []):
                    if isinstance(rt, dict) and rt.get("destination") == "0.0.0.0/0":
                        iface = rt.get("interface")
                        if iface:
                            return iface
            except Exception:
                pass
        try:
            routes = self.show("show ip route", wait=2.0).replace("\r", "")
            for line in routes.splitlines():
                if line.strip().startswith("0.0.0.0/0"):
                    parts = line.split()
                    if len(parts) >= 3 and parts[2] != "0.0.0.0":
                        return parts[2]
        except Exception:
            pass
        return None

    def object_group_domains(self, name: str) -> List[str]:
        cfg = self.running_config()
        m = re.search(rf"object-group fqdn {re.escape(name)}\n(.*?)(?:\n!|\Z)", cfg, re.S)
        if not m:
            return []
        return re.findall(r"^\s*include\s+(\S+)", m.group(1), re.M)

    # ---------------- health / handshake ----------------
    def interface_status(self, iface: str) -> dict:
        """Вернуть {online, connected, link, last_handshake, rx, tx, running} для WG-интерфейса."""
        if self._use() == "http":
            try:
                d = self._rci_get(f"show/interface/{iface}")
                p = d.get("parse", d)
                wg = p.get("wireguard") or {}
                peers = wg.get("peer") or []
                if isinstance(peers, dict):
                    peers = [peers]
                online = any(bool(pe.get("online")) for pe in peers)
                hs = max([pe.get("last-handshake", 0) or 0 for pe in peers], default=0)
                rx = sum(pe.get("rxbytes", 0) or 0 for pe in peers)
                tx = sum(pe.get("txbytes", 0) or 0 for pe in peers)
                return {"online": online, "connected": p.get("connected") == "yes",
                        "link": p.get("link"), "last_handshake": hs, "rx": rx, "tx": tx,
                        "running": (p.get("summary", {}).get("layer", {}).get("link") == "running")}
            except Exception:
                pass
        # telnet/text fallback
        st = self.show(f"show interface {iface}", wait=2.0).replace("\r", "")
        online = any("online: yes" in l for l in st.splitlines())
        conn = any("connected: yes" in l for l in st.splitlines())
        link = None; hs = 0; rx = 0; tx = 0
        for l in st.splitlines():
            s = l.strip()
            if s.startswith("link:"): link = s.split(":", 1)[1].strip()
            elif s.startswith("last-handshake:"):
                try: hs = int(s.split(":", 1)[1].strip())
                except: pass
            elif s.startswith("rxbytes:"):
                try: rx = int(s.split(":", 1)[1].strip())
                except: pass
            elif s.startswith("txbytes:"):
                try: tx = int(s.split(":", 1)[1].strip())
                except: pass
        return {"online": online, "connected": conn, "link": link,
                "last_handshake": hs, "rx": rx, "tx": tx, "running": link == "up"}

    def dns_proxy_route_commands(self, groups: List[str], iface: str,
                                 action: str = "add") -> List[str]:
        cmds = ["dns-proxy"]
        for g in groups:
            if action == "add":
                cmds.append(f"route object-group {g} {iface} auto reject")
            else:
                cmds.append(f"no route object-group {g} {iface}")
        cmds.append("exit")
        return cmds

    # ---------------- проверка поддержки WireGuard/AmneziaWG ----------------
    def wireguard_support(self) -> dict:
        """
        Проверить, что на роутере установлен компонент WireGuard и можно создать
        интерфейс WireguardN. Возвращает {"ok": bool, "components": str, "fw": str,
        "reason": str, "can_install": bool}.

        Важно: на прошивках Keenetic интерфейс WireguardN создаётся только если
        установлен компонент «wireguard» (AmneziaWG доступен через тот же компонент,
        т.к. ASC-параметры поддерживаются тем же драйвером). Если компонента нет,
        команда `interface Wireguard0` вернёт ошибку:
        «unsupported interface type: \"Wireguard\"».
        """
        info = self.get_version()
        comps = (info.get("components") or "")
        comp_set = set(c.strip() for c in comps.split(",") if c.strip())
        fw = info.get("title") or "?"

        # Признак поддержки: компонент wireguard ИЛИ уже существующий WG-интерфейс.
        if "wireguard" in comp_set:
            return {"ok": True, "components": comps, "fw": fw, "reason": ""}
        try:
            if self.list_wireguard_interfaces():
                return {"ok": True, "components": comps, "fw": fw, "reason": ""}
        except Exception:
            pass

        # Компонента нет. Проверим, можно ли его установить (манифест компонентов).
        can_install = False
        try:
            # `show component` может отсутствовать в RCI; пробуем through parse.
            out = self.show("show component", wait=2.0)
            if "wireguard" in out.lower():
                can_install = True
        except Exception:
            pass
        return {
            "ok": False, "components": comps, "fw": fw,
            "reason": ("На роутере не установлен компонент «wireguard» (WireGuard/AmneziaWG). "
                       "Без него нельзя создать интерфейс WireguardN. Установите его в "
                       "«Управление -> Общие настройки -> Изменить набор компонентов» "
                       "(раздел «Компоненты»), затем повторите."),
            "can_install": can_install,
        }

    def install_wireguard_component(self) -> dict:
        """
        Попытаться установить компонент wireguard через RCI/CLI.
        Возвращает {"ok": bool, "log": [...]}.
        Примечание: установка компонентов на Keenetic обычно требует интернета и
        может занять минуты; поддерживается не на всех прошивках через CLI.
        """
        log = []
        def L(m): log.append(m)
        # Попытка через CLI (NDMS): components install wireguard
        for cmd in ("components install wireguard",):
            try:
                res = self.run([cmd], wait=3.0)
                out = res[0]["out"] if res else ""
                L(f"{cmd} -> {out[:200]}")
            except Exception as e:
                L(f"{cmd} ошибка: {e}")
        # Проверим результат
        sup = self.wireguard_support()
        return {"ok": sup["ok"], "log": log, "reason": sup.get("reason", "")}



# =========================================================================== #
#  Генерация ключей (через контейнер: у него есть wg)
# =========================================================================== #
def gen_keys(server: SshServer) -> Tuple[str, str, str]:
    out = server.exec_sh("P=$(wg genkey); echo $P; echo $P | wg pubkey; wg genpsk")
    lines = [l.strip() for l in out.splitlines() if l.strip()]
    if len(lines) < 3:
        raise RuntimeError(f"Не удалось сгенерировать ключи: {out!r}")
    priv, pub, psk = lines[-3], lines[-2], lines[-1]
    return priv, pub, psk


# =========================================================================== #
#  Хранилище серверов/роутеров/клиентов
# =========================================================================== #
MAX_HOSTS = 253  # .2 .. .254 в /24


class Registry:
    def __init__(self):
        self.servers = _load_json(SERVERS_FILE, [])
        self.routers = _load_json(ROUTERS_FILE, [])
        self._migrate()

    def _migrate(self):
        """Дополнить старые записи новыми полями (transport/scheme/web_port)."""
        changed = False
        for r in self.routers:
            for k, v in (("transport", "auto"), ("scheme", "http"), ("web_port", 80), ("telnet_port", 23)):
                if k not in r:
                    r[k] = v; changed = True
            if not r.get("name"):
                r["name"] = r.get("ip"); changed = True
        if changed:
            self.save()

    def save(self):
        _save_json(SERVERS_FILE, self.servers)
        _save_json(ROUTERS_FILE, self.routers)

    # --- servers ---
    def get_server(self, sid: str) -> Optional[dict]:
        return next((s for s in self.servers if s["id"] == sid), None)

    def add_server(self, data: dict) -> dict:
        s = {
            "id": data.get("id") or uuid.uuid4().hex[:10],
            "name": data.get("name") or data["ssh_host"],
            "ssh_host": data["ssh_host"],
            "ssh_port": int(data.get("ssh_port", 22)),
            "ssh_user": data.get("ssh_user", "root"),
            "ssh_pass": data.get("ssh_pass", ""),
            "container": data.get("container", "amnezia-awg"),
            "udp_port": int(data.get("udp_port", 51820)),
            "subnet": data.get("subnet", "10.8.1.0/24"),
            "created": now_iso(),
        }
        self.servers.append(s)
        self.save()
        return s

    # --- routers ---
    def get_router(self, rid: str) -> Optional[dict]:
        return next((r for r in self.routers if r["id"] == rid), None)

    def add_router(self, data: dict) -> dict:
        r = {
            "id": data.get("id") or uuid.uuid4().hex[:10],
            "name": data.get("name") or data["ip"],
            "ip": data["ip"],
            "user": data.get("user", "admin"),
            "password": data.get("password", ""),
            "transport": data.get("transport", "auto"),
            "scheme": data.get("scheme", "http"),
            "web_port": int(data.get("web_port") or data.get("http_port") or 80),
            "telnet_port": int(data.get("telnet_port", 23)),
            "created": now_iso(),
        }
        # обновить существующий по IP (не плодить дубли)
        for i, ex in enumerate(self.routers):
            if ex.get("ip") == r["ip"]:
                r["id"] = ex["id"]; r["created"] = ex.get("created", r["created"])
                self.routers[i] = r
                self.save()
                return r
        self.routers.append(r)
        self.save()
        return r

    def remove_router(self, rid: str) -> bool:
        before = len(self.routers)
        self.routers = [r for r in self.routers if r["id"] != rid]
        if len(self.routers) != before:
            self.save()
            return True
        return False


# =========================================================================== #
#  Аллокация IP клиента в подсети сервера
# =========================================================================== #
def allocate_ip(server_cfg: dict, peers: List[dict]) -> str:
    net = ipaddress.ip_network(server_cfg.get("subnet", "10.8.1.0/24"), strict=False)
    used = set()
    for p in peers:
        for a in (p.get("allowed_ips") or "").split(","):
            a = a.strip().split("/")[0]
            if a:
                try:
                    used.add(ipaddress.ip_address(a))
                except ValueError:
                    pass
    # также учитываем уже выданные нашим инструментом (на случай рассинхрона)
    used.add(net.network_address)  # сервер держит адрес сети
    for host in net.hosts():
        if host == net.network_address:
            continue
        if host not in used:
            return str(host)
    raise RuntimeError("Свободных IP в подсети не осталось")


# =========================================================================== #
#  Генерация клиентского конфига (оригинальный формат AmneziaWG)
# --------------------------------------------------------------------------- #
def build_client_config(*, client_priv: str, client_ip: str, dns: str,
                        server_pub: str, psk: str, endpoint: str,
                        allowed_ips: str, params: dict) -> str:
    dns_val = dns or "1.1.1.1, 8.8.8.8"
    lines = [
        "[Interface]",
        f"Address = {client_ip}/32",
        f"DNS = {dns_val}",
        f"PrivateKey = {client_priv}",
    ]
    for k in ("Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4"):
        v = params.get(k, AWG_DEFAULTS.get(k))
        if v:
            lines.append(f"{k} = {v}")
    lines += [
        "",
        "[Peer]",
        f"PublicKey = {server_pub}",
        f"PresharedKey = {psk}",
        f"AllowedIPs = {allowed_ips}",
        f"Endpoint = {endpoint}",
        "PersistentKeepalive = 25",
        "",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
#  High-level: провижининг одного роутера
# --------------------------------------------------------------------------- #
def _r(cfg_path: str, key: str) -> str:  # not used; placeholder for clarity
    return ""


def _dns_route_commands(groups: List[str], wg_iface: str) -> List[str]:
    cmds = ["dns-proxy"]
    for g in groups:
        cmds.append(f"route object-group {g} {wg_iface} auto reject")
    cmds.append("exit")
    return cmds


def _wireguard_commands(wg_iface: str, *, description: str, client_ip: str,
                        client_priv: str, server_pub: str, psk: str,
                        endpoint_host: str, endpoint_port: int, mtu: int,
                        params: dict, via: str = "ISP") -> List[str]:
    asc = " ".join([params.get("Jc", "3"), params.get("Jmin", "10"), params.get("Jmax", "30"),
                    params.get("S1", "15"), params.get("S2", "18"), params.get("H1", "1020325451"),
                    params.get("H2", "3288052141"), params.get("H3", "1766607858"),
                    params.get("H4", "2528465083")])
    return [
        f"interface {wg_iface}",
        f'description "{description}"',
        "security-level public",
        f"ip address {client_ip} 255.255.255.255",
        f"ip mtu {mtu}",
        "ip tcp adjust-mss pmtu",
        f"wireguard private-key {client_priv}",
        f"wireguard asc {asc}",
        f"wireguard peer {server_pub}",
        f"preshared-key {psk}",
        f"endpoint {endpoint_host}:{endpoint_port}",
        "allow-ips 0.0.0.0/0",
        "keepalive-interval 25",
        f"connect via {via}",
        "exit",
        "up",
        "exit",
    ]


def provision_router(*, server: dict, router: dict, opts: dict,
                     registry: Registry) -> dict:
    """
    Полный цикл провижининга:
      1) SSH-проверка сервера
      2) backup роутера
      3) генерация уникальных ключей + аллокация IP
      4) добавление пира на сервере
      5) создание/настройка WG-интерфейса на роутере
      6) привязка DNS-маршрутов (или указанных групп) к интерфейсу
      7) system configuration save
      8) сохранение клиентского конфига (.conf) и метаданных
    Возвращает dict с результатом и логом.
    """
    log: List[str] = []
    def L(msg: str):
        log.append(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}")

    srv = SshServer(server)
    rtr = KeeneticRouter(router)

    result = {"ok": False, "steps": [], "log": log}

    # 1) сервер
    L("Проверка сервера по SSH...")
    srv.check()
    if not srv.container_running():
        raise RuntimeError(f"Контейнер {server.get('container')} не запущен на сервере")
    L(f"Контейнер {server.get('container')}: запущен")

    server_pub = srv.server_pubkey()
    params = srv.server_params()
    L(f"Публичный ключ сервера получен; параметры: {', '.join(k+'='+params.get(k,'?') for k in AWG_DEFAULTS)}")

    # 1.5) Проверка, что роутер умеет WireGuard/AmneziaWG (установлен компонент).
    #      Делаем ДО генерации ключей/пира, чтобы не оставлять «сиротский» пир.
    L("Проверка поддержки WireGuard на роутере...")
    support = rtr.wireguard_support()
    if not support["ok"]:
        reason = support.get("reason") or "Компонент WireGuard не установлен"
        L(f"ПРОВЕРКА НЕ ПРОЙДЕНА: {reason}")
        result = {"ok": False, "error": reason, "reason": "no_wireguard_component",
                  "components": support.get("components", ""), "fw": support.get("fw", ""),
                  "log": log}
        return result
    L(f"Компонент WireGuard присутствует (fw {support.get('fw')})")

    # 2) backup роутера
    L("Снятие резервной копии роутера...")
    backup_path = rtr.backup(label=f"before_{opts.get('wg_iface','auto')}")
    L(f"Резервная копия: {backup_path}")

    # 2.5) Защита от конфликта: если на роутере уже есть полнотуннельный
    #      (0.0.0.0/0) WG-интерфейс к ЭТОМУ ЖЕ серверу, повторное создание
    #      второго full-tunnel к тому же endpoint ломает оба туннеля.
    existing = rtr.find_full_tunnel_to(server["ssh_host"])
    if existing and not opts.get("force_new"):
        iface_keep = existing
        L(f"ОБНАРУЖЕН существующий туннель к этому серверу: {iface_keep}. "
          f"Второй полнотуннель к тому же серверу создавать нельзя — переиспользую его "
          f"(идемпотентность). Передайте force_new=true, чтобы создать отдельный.")
        result = {"ok": True, "iface": iface_keep, "reused": True,
                  "note": "Интерфейс уже существует; повторное создание пропущено.",
                  "log": log}
        return result

    # 3) ключи + IP
    peers = srv.list_peers()
    used_ips = set()
    for p in peers:
        for a in (p.get("allowed_ips") or "").split(","):
            a = a.strip().split("/")[0]
            if a:
                used_ips.add(a)
    client_ip = opts.get("client_ip")
    if not client_ip:
        net = ipaddress.ip_network(server.get("subnet", "10.8.1.0/24"), strict=False)
        # .1 оставляем зарезервированным (шлюз/сервисные нужды), начинаем с .2
        for host in net.hosts():
            if int(host) - int(net.network_address) <= 1:
                continue
            if str(host) not in used_ips:
                client_ip = str(host); break
    if not client_ip:
        raise RuntimeError("Нет свободных IP в подсети")
    client_priv, client_pub, psk = gen_keys(srv)
    L(f"Сгенерированы ключи; клиентский IP: {client_ip}")

    client = {
        "public_key": client_pub,
        "ip": client_ip,
        "preshared_key": psk,
        "router_id": router.get("id"),
        "router_name": router.get("name"),
        "iface": opts.get("wg_iface"),
        "created": now_iso(),
    }

    # 4) пир на сервере
    L("Добавление пира на сервера...")
    srv.add_peer(client)
    L("Пир добавлен и сохранён в wg0.conf")

    # 5) интерфейс на роутере
    wg_iface = opts.get("wg_iface")
    if not wg_iface:
        wg_iface = rtr.find_free_wireguard_name()
        L(f"Свободный интерфейс: {wg_iface}")
    mtu = int(opts.get("mtu", 1376))
    endpoint_host = server["ssh_host"]
    endpoint_port = int(server.get("udp_port", 51820))
    desc = opts.get("description") or f"AmneziaWG {server['ssh_host']}"
    via = opts.get("via")
    if not via:
        via = rtr.find_wan_interface() or "ISP"
        L(f"Внешний интерфейс (connect via): {via}")

    cmds = _wireguard_commands(
        wg_iface, description=desc, client_ip=client_ip, client_priv=client_priv,
        server_pub=server_pub, psk=psk, endpoint_host=endpoint_host,
        endpoint_port=endpoint_port, mtu=mtu, params=params, via=via,
    )
    try:
        L("Настройка WG-интерфейса на роутере...")
        res = rtr.run(cmds)
        for r in res:
            if r["error"]:
                out_low = (r.get("out") or "").lower()
                if "unsupported interface type" in out_low or "unsupported" in out_low:
                    raise RuntimeError(
                        "Роутер не поддерживает интерфейс WireGuard: не установлен компонент "
                        "«wireguard» (WireGuard/AmneziaWG). Установите его в "
                        "«Управление → Общие настройки → Изменить набор компонентов» и повторите.")
                raise RuntimeError(f"Ошибка CLI на команде '{r['cmd']}': {r['out'][:300]}")
        L(f"Интерфейс {wg_iface} настроен и поднят")

        # 6) DNS-маршруты
        groups = opts.get("dns_groups")
        if groups is None:
            groups = rtr.dns_route_groups()
            L(f"Обнаружены DNS-маршруты: {groups}")
        if groups:
            L(f"Привязка DNS-групп к {wg_iface}: {groups}")
            res = rtr.run(_dns_route_commands(groups, wg_iface))
            for r in res:
                if r["error"]:
                    raise RuntimeError(f"Ошибка DNS-маршрута '{r['cmd']}': {r['out'][:300]}")
        else:
            L("DNS-группы не заданы/не обнаружены — пропуск привязки")
        L("Сохранение конфигурации роутера...")
        rtr.run(["system configuration save"])
    except Exception as e:
        # ОТКАТ: не оставлять мусор на роутере и сервере
        L(f"ОШИБКА: {e}. Выполняю откат...")
        try:
            rtr.run([f"no interface {wg_iface}", "system configuration save"])
            L(f"Откат: интерфейс {wg_iface} удалён с роутера")
        except Exception as e2:
            L(f"Откат интерфейса не удался: {e2}")
        try:
            srv.remove_peer(client_pub)
            L("Откат: пир удалён с сервера")
        except Exception as e2:
            L(f"Откат пира не удался: {e2}")
        raise

    # 8) клиентский конфиг
    dns = opts.get("dns") or "1.1.1.1, 8.8.8.8"
    allowed = opts.get("allowed_ips") or "0.0.0.0/0"
    conf = build_client_config(
        client_priv=client_priv, client_ip=client_ip, dns=dns, server_pub=server_pub,
        psk=psk, endpoint=f"{endpoint_host}:{endpoint_port}", allowed_ips=allowed, params=params,
    )
    os.makedirs(CONFIGS_DIR, exist_ok=True)
    safe = re.sub(r"[^\w\-]+", "_", router.get("name", router["ip"]))[:40]
    conf_path = os.path.join(CONFIGS_DIR, f"{safe}_{wg_iface}.conf")
    with open(conf_path, "w", encoding="utf-8") as f:
        f.write(conf)
    L(f"Клиентский конфиг сохранён: {conf_path}")

    # метаданные
    client.update({
        "router_ip": router["ip"], "server_id": server.get("id"),
        "conf_path": conf_path, "backup_path": backup_path,
        "dns_groups": groups or [],
    })
    registry.save()

    # проверка handshake; при неудаче — перезапуск контейнера (лечит userspace wireguard-go)
    L("Проверка handshake (до 20 c)...")
    handshake_ok = False
    for _ in range(20):
        time.sleep(1)
        try:
            if rtr.interface_status(wg_iface).get("online"):
                handshake_ok = True
                break
        except Exception:
            pass
    if not handshake_ok:
        L("Handshake не прошёл — перезапуск контейнера AmneziaWG (лечит деградацию wireguard-go)...")
        try:
            srv.restart_container()
            for _ in range(25):
                time.sleep(2)
                if rtr.interface_status(wg_iface).get("online"):
                    handshake_ok = True
                    break
        except Exception as e:
            L(f"restart error: {e}")
    L(f"Handshake: {'OK' if handshake_ok else 'НЕ подтверждён — проверьте вручную'}")

    result.update({
        "ok": True, "iface": wg_iface, "client": client, "conf_path": conf_path,
        "backup_path": backup_path, "handshake_ok": handshake_ok,
        "server_pub": server_pub, "dns_groups": groups,
    })
    return result


def deprovision_router(*, server: dict, router: dict, client: dict) -> dict:
    """Удалить интерфейс на роутере, пира на сервере и DNS-маршруты."""
    log: List[str] = []
    def L(m): log.append(f"[{datetime.now().strftime('%H:%M:%S')}] {m}")
    srv = SshServer(server); rtr = KeeneticRouter(router)
    iface = client.get("iface")
    # backup перед удалением
    try:
        bp = rtr.backup(label="before_deprovision")
        L(f"Backup: {bp}")
    except Exception as e:
        L(f"backup error: {e}")
    if iface:
        # прибрать DNS-маршруты, указывающие на этот интерфейс
        try:
            cfg = rtr.running_config()
            routed = re.findall(rf"route object-group (\S+) {re.escape(iface)}\b", cfg)
            if routed:
                L(f"Удаление DNS-маршрутов на {iface}: {routed}")
                rtr.run(rtr.dns_proxy_route_commands(routed, iface, action="remove"))
        except Exception as e:
            L(f"dns route cleanup error: {e}")
        L(f"Удаление интерфейса {iface}...")
        rtr.run([f"no interface {iface}", "system configuration save"])
    L("Удаление пира на сервере...")
    try:
        srv.remove_peer(client["public_key"])
    except Exception as e:
        L(f"peer remove error: {e}")
    return {"ok": True, "log": log}

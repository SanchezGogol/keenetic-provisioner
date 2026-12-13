#!/usr/bin/env python3
"""
app.py — веб-интерфейс провижинера Keenetic AmneziaWG.

Запуск:
    python app.py [--host 127.0.0.1] [--port 8088]

По умолчанию слушает только 127.0.0.1 (локально, безопасно).
Откройте http://127.0.0.1:8088
"""
from __future__ import annotations
import argparse
import json
import mimetypes
import os
import re
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote

import core

BASE_DIR = core.BASE_DIR
STATIC_DIR = os.path.join(BASE_DIR, "static")
_LOCK = threading.Lock()

MAX_BODY = 2 * 1024 * 1024


def _json(data, status=200, ctype="application/json; charset=utf-8"):
    body = json.dumps(data, ensure_ascii=False).encode("utf-8")
    return status, ctype, body


class Handler(BaseHTTPRequestHandler):
    server_version = "KeeneticProvisioner/1.0"

    # ---------- helpers ----------
    def _send(self, status, ctype, body: bytes, extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return {}
        if length > MAX_BODY:
            raise ValueError("Тело запроса слишком большое")
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            raise ValueError("Некорректный JSON")

    def log_message(self, fmt, *args):
        # компактный лог
        print(f"[web] {self.address_string()} {fmt % args}")

    # ---------- routing ----------
    def do_GET(self):
        try:
            self._route_get()
        except Exception as e:
            self._send(*_json({"ok": False, "error": str(e)}, 500))

    def do_POST(self):
        try:
            self._route_post()
        except Exception as e:
            traceback.print_exc()
            self._send(*_json({"ok": False, "error": str(e)}, 500))

    def do_DELETE(self):
        try:
            self._route_delete()
        except Exception as e:
            self._send(*_json({"ok": False, "error": str(e)}, 500))

    # ---------- GET ----------
    def _route_get(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/" or path == "/index.html":
            return self._serve_static("index.html")
        if path.startswith("/static/"):
            return self._serve_static(path[len("/static/"):])

        if path == "/api/state":
            reg = core.Registry()
            return self._send(*_json(self._state(reg)))

        if path == "/api/configs":
            return self._send(*_json({"ok": True, "configs": self._list_dir(core.CONFIGS_DIR)}))

        if path.startswith("/api/configs/"):
            name = unquote(path[len("/api/configs/"):])
            return self._download(os.path.join(core.CONFIGS_DIR, name))

        if path == "/api/backups":
            return self._send(*_json({"ok": True, "backups": self._list_dir(core.BACKUPS_DIR)}))

        if path.startswith("/api/backups/"):
            name = unquote(path[len("/api/backups/"):])
            return self._download(os.path.join(core.BACKUPS_DIR, name))

        if path == "/api/clients":
            q = parse_qs(parsed.query)
            sid = (q.get("server") or [""])[0]
            reg = core.Registry(); s = reg.get_server(sid)
            if not s:
                return self._send(*_json({"ok": False, "error": "server not found"}, 404))
            srv = core.SshServer(s)
            return self._send(*_json({"ok": True, "wg": srv.wg_show(), "peers": srv.list_peers()}))

        if path == "/api/router-info":
            q = parse_qs(parsed.query)
            rid = (q.get("router") or [""])[0]
            reg = core.Registry(); r = reg.get_router(rid)
            if not r:
                return self._send(*_json({"ok": False, "error": "router not found"}, 404))
            rt = core.KeeneticRouter(r)
            try:
                info = rt.get_version()
            except Exception as e:
                # роутер недоступен (таймаут/сеть) — понятная ошибка вместо 500
                return self._send(*_json({"ok": False, "error": f"Роутер недоступен: {e}"}, 200))
            try:
                info["wireguard_interfaces"] = rt.list_wireguard_interfaces()
                info["dns_groups"] = rt.dns_route_groups()
            except Exception as e:
                return self._send(*_json({"ok": False, "error": f"Роутер недоступен: {e}"}, 200))
            try:
                sup = rt.wireguard_support()
                info["wireguard_ok"] = sup["ok"]
                info["wireguard_reason"] = sup.get("reason", "")
            except Exception as e:
                info["wireguard_ok"] = False
                info["wireguard_reason"] = str(e)
            info["ok"] = True
            return self._send(*_json(info))

        return self._send(*_json({"ok": False, "error": "not found"}, 404))

    # ---------- POST ----------
    def _route_post(self):
        path = urlparse(self.path).path
        body = self._read_json()

        if path == "/api/import-env":
            imp = core.import_from_env()
            reg = core.Registry()
            added = {}
            with _LOCK:
                if imp["server"]:
                    added["server"] = reg.add_server(imp["server"])
                if imp["router"]:
                    added["router"] = reg.add_router(imp["router"])
            return self._send(*_json({"ok": True, "added": added}))

        if path == "/api/servers":
            if not body.get("ssh_host"):
                return self._send(*_json({"ok": False, "error": "ssh_host обязателен"}, 400))
            with _LOCK:
                reg = core.Registry()
                s = reg.add_server(body)
            return self._send(*_json({"ok": True, "server": self._mask_server(s)}))

        if re.match(r"^/api/servers/[^/]+/deploy$", path):
            sid = path.split("/")[3]
            reg = core.Registry(); s = reg.get_server(sid)
            if not s:
                return self._send(*_json({"ok": False, "error": "server not found"}, 404))
            srv = core.SshServer(s)
            with _LOCK:
                try:
                    res = srv.deploy(force=bool(body.get("force")))
                except Exception as e:
                    traceback.print_exc()
                    return self._send(*_json({"ok": False, "error": str(e)}, 500))
            return self._send(*_json(res))

        if re.match(r"^/api/servers/[^/]+/test$", path):
            sid = path.split("/")[3]
            reg = core.Registry(); s = reg.get_server(sid)
            if not s:
                return self._send(*_json({"ok": False, "error": "server not found"}, 404))
            srv = core.SshServer(s)
            out = {"ok": True, "check": srv.check(), "container": srv.container_status()}
            try:
                out["server_pubkey"] = srv.server_pubkey()
                out["params"] = srv.server_params()
                out["peers"] = srv.list_peers()
            except Exception as e:
                out["ok"] = False; out["error"] = str(e)
            return self._send(*_json(out))

        if path == "/api/routers":
            if not body.get("ip"):
                return self._send(*_json({"ok": False, "error": "ip обязателен"}, 400))
            with _LOCK:
                reg = core.Registry()
                r = reg.add_router(body)
            return self._send(*_json({"ok": True, "router": self._mask_router(r)}))

        if re.match(r"^/api/routers/[^/]+/test$", path):
            rid = path.split("/")[3]
            reg = core.Registry(); r = reg.get_router(rid)
            if not r:
                return self._send(*_json({"ok": False, "error": "router not found"}, 404))
            rt = core.KeeneticRouter(r)
            try:
                info = rt.get_version()
            except Exception as e:
                return self._send(*_json({"ok": False, "error": f"Роутер недоступен: {e}"}))
            info["ok"] = True
            info["wireguard_interfaces"] = rt.list_wireguard_interfaces()
            info["dns_groups"] = rt.dns_route_groups()
            try:
                sup = rt.wireguard_support()
                info["wireguard_ok"] = sup["ok"]
                info["wireguard_reason"] = sup.get("reason", "")
                info["components"] = sup.get("components", "")
            except Exception as e:
                info["wireguard_ok"] = False
                info["wireguard_reason"] = str(e)
            return self._send(*_json(info))

        if path == "/api/backup":
            rid = body.get("router_id")
            reg = core.Registry(); r = reg.get_router(rid)
            if not r:
                return self._send(*_json({"ok": False, "error": "router not found"}, 404))
            path_out = core.KeeneticRouter(r).backup(label="manual_web")
            return self._send(*_json({"ok": True, "backup": os.path.basename(path_out)}))

        if path == "/api/provision":
            return self._do_provision(body)

        if path == "/api/deprovision":
            return self._do_deprovision(body)

        return self._send(*_json({"ok": False, "error": "not found"}, 404))

    # ---------- DELETE ----------
    def _route_delete(self):
        path = urlparse(self.path).path
        m = re.match(r"^/api/servers/([^/]+)$", path)
        if m:
            with _LOCK:
                reg = core.Registry()
                before = len(reg.servers)
                reg.servers = [s for s in reg.servers if s["id"] != m.group(1)]
                reg.save()
            return self._send(*_json({"ok": True, "deleted": len(reg.servers) < before}))
        m = re.match(r"^/api/routers/([^/]+)$", path)
        if m:
            with _LOCK:
                reg = core.Registry()
                ok = reg.remove_router(m.group(1))
            return self._send(*_json({"ok": True, "deleted": ok}))
        return self._send(*_json({"ok": False, "error": "not found"}, 404))

    # ---------- operations ----------
    def _do_provision(self, body):
        reg = core.Registry()
        s = reg.get_server(body.get("server_id", ""))
        r = reg.get_router(body.get("router_id", ""))
        if not s or not r:
            return self._send(*_json({"ok": False, "error": "server/router не найден(ы)"}, 400))
        opts = {
            "wg_iface": body.get("iface") or None,
            "dns_groups": body.get("dns_groups"),  # None => авто
            "dns": body.get("dns") or "1.1.1.1, 8.8.8.8",
            "allowed_ips": body.get("allowed_ips") or "0.0.0.0/0",
            "mtu": int(body.get("mtu") or 1376),
            "description": body.get("description"),
        }
        with _LOCK:
            try:
                res = core.provision_router(server=s, router=r, opts=opts, registry=reg)
            except Exception as e:
                traceback.print_exc()
                return self._send(*_json({"ok": False, "error": str(e)}, 500))
        return self._send(*_json(res))

    def _do_deprovision(self, body):
        reg = core.Registry()
        s = reg.get_server(body.get("server_id", ""))
        r = reg.get_router(body.get("router_id", ""))
        if not s or not r:
            return self._send(*_json({"ok": False, "error": "server/router не найден(ы)"}, 400))
        client = {"iface": body.get("iface"), "public_key": body.get("peer")}
        if not client["public_key"]:
            return self._send(*_json({"ok": False, "error": "peer (public key) обязателен"}, 400))
        with _LOCK:
            res = core.deprovision_router(server=s, router=r, client=client)
        return self._send(*_json(res))

    # ---------- misc ----------
    def _state(self, reg: core.Registry):
        return {
            "ok": True,
            "servers": [self._mask_server(s) for s in reg.servers],
            "routers": [self._mask_router(r) for r in reg.routers],
            "configs": self._list_dir(core.CONFIGS_DIR),
            "backups": self._list_dir(core.BACKUPS_DIR),
        }

    @staticmethod
    def _mask_server(s):
        out = dict(s)
        if out.get("ssh_pass"):
            out["ssh_pass"] = "***"
        return out

    @staticmethod
    def _mask_router(r):
        out = dict(r)
        if out.get("password"):
            out["password"] = "***"
        return out

    @staticmethod
    def _list_dir(d):
        if not os.path.isdir(d):
            return []
        items = []
        for n in sorted(os.listdir(d), reverse=True):
            p = os.path.join(d, n)
            if os.path.isfile(p):
                items.append({"name": n, "size": os.path.getsize(p),
                              "mtime": int(os.path.getmtime(p))})
        return items

    def _download(self, path):
        path = os.path.abspath(path)
        root = os.path.abspath(core.BASE_DIR)
        if not path.startswith(root) or not os.path.isfile(path):
            return self._send(*_json({"ok": False, "error": "file not found"}, 404))
        ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
        with open(path, "rb") as f:
            data = f.read()
        self._send(200, ctype, data, {"Content-Disposition": f'attachment; filename="{os.path.basename(path)}"'})

    def _serve_static(self, rel):
        rel = rel.replace("\\", "/").lstrip("/")
        path = os.path.abspath(os.path.join(STATIC_DIR, rel))
        if not path.startswith(os.path.abspath(STATIC_DIR)) or not os.path.isfile(path):
            return self._send(*_json({"ok": False, "error": "not found"}, 404))
        ctype = mimetypes.guess_type(path)[0] or "text/plain; charset=utf-8"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            if "charset" not in ctype:
                ctype += "; charset=utf-8"
        with open(path, "rb") as f:
            self._send(200, ctype, f.read())


def main():
    ap = argparse.ArgumentParser(description="Keenetic AmneziaWG Provisioner Web UI")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8088)
    args = ap.parse_args()
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Keenetic Provisioner UI: http://{args.host}:{args.port}")
    print("Ctrl+C для остановки")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nОстановлено")
        srv.shutdown()


if __name__ == "__main__":
    main()

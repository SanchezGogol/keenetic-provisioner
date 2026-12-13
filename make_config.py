#!/usr/bin/env python3
"""
make_config.py — сгенерировать НОВЫЙ клиентский конфиг AmneziaWG v1.0 без
настройки роутера (для ручного импорта через веб-интерфейс Keenetic или
для клиента на ПК/телефоне).

Каждый вызов создаёт уникальную пару ключей + PSK + свободный IP, добавляет
пира на сервере и сохраняет .conf в папку configs/.

Пример:
  python make_config.py --server <server_id> --name "Офис-Казань"
"""
from __future__ import annotations
import argparse, json, os, re, sys, ipaddress
import core


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", required=True)
    ap.add_argument("--name", default="client")
    ap.add_argument("--dns", default="1.1.1.1, 8.8.8.8")
    ap.add_argument("--allowed-ips", default="0.0.0.0/0")
    args = ap.parse_args()

    reg = core.Registry()
    s = reg.get_server(args.server) or next((x for x in reg.servers if x["ssh_host"] == args.server), None)
    if not s:
        print("server not found", file=sys.stderr); sys.exit(2)

    srv = core.SshServer(s)
    server_pub = srv.server_pubkey()
    params = srv.server_params()
    peers = srv.list_peers()

    used = set()
    for p in peers:
        for a in (p.get("allowed_ips") or "").split(","):
            a = a.strip().split("/")[0]
            if a:
                used.add(a)
    net = ipaddress.ip_network(s.get("subnet", "10.8.1.0/24"), strict=False)
    client_ip = None
    for host in net.hosts():
        if int(host) - int(net.network_address) <= 1:
            continue
        if str(host) not in used:
            client_ip = str(host); break
    if not client_ip:
        print("no free IP", file=sys.stderr); sys.exit(3)

    priv, pub, psk = core.gen_keys(srv)
    client = {"public_key": pub, "ip": client_ip, "preshared_key": psk, "created": core.now_iso()}
    srv.add_peer(client)

    conf = core.build_client_config(
        client_priv=priv, client_ip=client_ip, dns=args.dns, server_pub=server_pub,
        psk=psk, endpoint=f"{s['ssh_host']}:{s['udp_port']}",
        allowed_ips=args.allowed_ips, params=params,
    )
    os.makedirs(core.CONFIGS_DIR, exist_ok=True)
    safe = re.sub(r"[^\w\-]+", "_", args.name)[:40]
    path = os.path.join(core.CONFIGS_DIR, f"{safe}.conf")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(conf)
    print("Client IP:", client_ip)
    print("Saved:", path)
    print("ВАЖНО: конфиг содержит приватный ключ — храните конфиденциально.")


if __name__ == "__main__":
    main()

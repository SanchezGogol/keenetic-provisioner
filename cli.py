#!/usr/bin/env python3
"""
cli.py — headless-интерфейс провижинера Keenetic AmneziaWG.

Примеры:
  python cli.py import-env
  python cli.py servers
  python cli.py servers test --id <server_id>
  python cli.py routers
  python cli.py router-version --router <router_id>
  python cli.py clients --server <server_id>
  python cli.py provision --server <server_id> --router <router_id> [--dns-groups a,b] [--iface Wireguard1] [--dns "1.1.1.1, 8.8.8.8"]
  python cli.py deprovision --server <server_id> --router <router_id> --peer <public_key>
  python cli.py backup --router <router_id>
"""
from __future__ import annotations
import argparse, json, sys, os
import core


def _find(reg, kind, val):
    if kind == "server":
        it = next((s for s in reg.servers if s["id"] == val or s.get("name") == val or s.get("ssh_host") == val), None)
    else:
        it = next((r for r in reg.routers if r["id"] == val or r.get("name") == val or r.get("ip") == val), None)
    if not it:
        print(f"{kind} '{val}' не найден", file=sys.stderr); sys.exit(2)
    return it


def cmd_import_env(args):
    reg = core.Registry()
    imp = core.import_from_env()
    if imp["server"]:
        s = reg.add_server(imp["server"]); print("server added:", s["id"], s["ssh_host"])
    if imp["router"]:
        r = reg.add_router(imp["router"]); print("router added:", r["id"], r["ip"])
    if not imp["server"] and not imp["router"]:
        print("В .env не найдено данных для импорта")


def _mask(s):
    return (s[:2] + "***") if s else ""


def cmd_servers(args):
    reg = core.Registry()
    for s in reg.servers:
        print(json.dumps({
            "id": s["id"], "name": s["name"], "ssh": f"{s['ssh_user']}@{s['ssh_host']}:{s['ssh_port']}",
            "pass": _mask(s.get("ssh_pass")), "container": s["container"], "udp_port": s["udp_port"],
            "subnet": s["subnet"],
        }, ensure_ascii=False))


def cmd_servers_test(args):
    reg = core.Registry(); s = _find(reg, "server", args.id)
    srv = core.SshServer(s)
    print(json.dumps(srv.check(), ensure_ascii=False, indent=2))
    print("container:", srv.container_status())
    print("server pubkey:", srv.server_pubkey())
    print("params:", srv.server_params())
    peers = srv.list_peers()
    print(f"peers: {len(peers)}")
    for p in peers:
        print("  -", p["public_key"][:16] + "...", p["allowed_ips"], "hs=", p["latest_handshake"])


def cmd_routers(args):
    reg = core.Registry()
    for r in reg.routers:
        print(json.dumps({"id": r["id"], "name": r["name"], "ip": r["ip"],
                          "user": r["user"], "pass": _mask(r.get("password"))}, ensure_ascii=False))


def cmd_router_version(args):
    reg = core.Registry(); r = _find(reg, "router", args.router)
    rt = core.KeeneticRouter(r)
    print(json.dumps(rt.get_version(), ensure_ascii=False, indent=2))
    print("Wireguard interfaces:", rt.list_wireguard_interfaces())
    print("DNS route groups:", rt.dns_route_groups())


def cmd_clients(args):
    reg = core.Registry(); s = _find(reg, "server", args.server)
    srv = core.SshServer(s)
    print(srv.wg_show())


def cmd_provision(args):
    reg = core.Registry()
    s = _find(reg, "server", args.server); r = _find(reg, "router", args.router)
    opts = {
        "wg_iface": args.iface,
        "dns_groups": args.dns_groups.split(",") if args.dns_groups else None,
        "dns": args.dns,
        "allowed_ips": args.allowed_ips,
        "mtu": args.mtu,
    }
    res = core.provision_router(server=s, router=r, opts=opts, registry=reg)
    print("\n".join(res["log"]))
    print("\nRESULT:", json.dumps({k: v for k, v in res.items() if k != "log"}, ensure_ascii=False, indent=2))


def cmd_deprovision(args):
    reg = core.Registry()
    s = _find(reg, "server", args.server); r = _find(reg, "router", args.router)
    client = {"iface": args.iface, "public_key": args.peer}
    res = core.deprovision_router(server=s, router=r, client=client)
    print("\n".join(res["log"]))


def cmd_backup(args):
    reg = core.Registry(); r = _find(reg, "router", args.router)
    path = core.KeeneticRouter(r).backup(label="manual")
    print("Backup:", path)


def cmd_deploy_server(args):
    reg = core.Registry()
    if args.id:
        s = _find(reg, "server", args.id)
    else:
        # создать сервер из аргументов и добавить в реестр
        if not (args.host and args.user):
            print("Нужен --id существующего сервера или --host/--user/--pass", file=sys.stderr); sys.exit(2)
        s = reg.add_server({
            "name": args.name or f"VPS {args.host}",
            "ssh_host": args.host, "ssh_port": args.ssh_port,
            "ssh_user": args.user, "ssh_pass": args.password or "",
            "container": args.container, "udp_port": args.udp_port, "subnet": args.subnet,
        })
        print("server added:", s["id"], s["ssh_host"])
    srv = core.SshServer(s)
    res = srv.deploy(force=args.force)
    print("\n".join(res["log"]))
    print("\nRESULT:", json.dumps({k: v for k, v in res.items() if k != "log"}, ensure_ascii=False, indent=2))


def main():
    p = argparse.ArgumentParser(description="Keenetic AmneziaWG Provisioner CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("import-env")
    sp = sub.add_parser("servers"); sp.set_defaults(func=cmd_servers)
    sp = sub.add_parser("servers-test"); sp.add_argument("--id", required=True); sp.set_defaults(func=cmd_servers_test)
    sp = sub.add_parser("routers"); sp.set_defaults(func=cmd_routers)
    sp = sub.add_parser("router-version"); sp.add_argument("--router", required=True); sp.set_defaults(func=cmd_router_version)
    sp = sub.add_parser("clients"); sp.add_argument("--server", required=True); sp.set_defaults(func=cmd_clients)
    sp = sub.add_parser("deploy-server")
    sp.add_argument("--id", help="id существующего сервера в реестре")
    sp.add_argument("--host"); sp.add_argument("--name"); sp.add_argument("--user")
    sp.add_argument("--pass", dest="password"); sp.add_argument("--ssh-port", dest="ssh_port", type=int, default=22)
    sp.add_argument("--container", default="amnezia-awg")
    sp.add_argument("--udp-port", dest="udp_port", type=int, default=51820)
    sp.add_argument("--subnet", default="10.8.1.0/24")
    sp.add_argument("--force", action="store_true", help="пересоздать контейнер")
    sp.set_defaults(func=cmd_deploy_server)
    sp = sub.add_parser("provision")
    sp.add_argument("--server", required=True); sp.add_argument("--router", required=True)
    sp.add_argument("--iface"); sp.add_argument("--dns-groups"); sp.add_argument("--dns")
    sp.add_argument("--allowed-ips", dest="allowed_ips"); sp.add_argument("--mtu", type=int, default=1376)
    sp.set_defaults(func=cmd_provision)
    sp = sub.add_parser("deprovision")
    sp.add_argument("--server", required=True); sp.add_argument("--router", required=True)
    sp.add_argument("--peer", required=True); sp.add_argument("--iface")
    sp.set_defaults(func=cmd_deprovision)
    sp = sub.add_parser("backup"); sp.add_argument("--router", required=True); sp.set_defaults(func=cmd_backup)

    # import-env needs its own handler
    args = p.parse_args()
    if args.cmd == "import-env":
        cmd_import_env(args)
    else:
        args.func(args)


if __name__ == "__main__":
    main()

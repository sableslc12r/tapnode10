#!/usr/bin/env python3
"""token自动补充协议 · CLI（给 agent / 人用）。

用法：
  python3 -m tap.cli healthz
  python3 -m tap.cli sites
  python3 -m tap.cli site show <host>
  python3 -m tap.cli site add <host> --base-url https://api.x.com --home-url https://x.com/ \
        --protocols chat,messages --models '*' --instance A
  python3 -m tap.cli account add <host> --key <PLAINTEXT_KEY> --label 手动补号 --agent hermes
  python3 -m tap.cli ban list
  python3 -m tap.cli ban rm <host> --by hermes --reason '已复测 3 次通过'
  python3 -m tap.cli notes <host>
  python3 -m tap.cli audit --limit 10
  python3 -m tap.cli audit 12
  python3 -m tap.cli stats

凭据只经 HTTPS/HTTP 到本机 127.0.0.1，不落日志；落库时自动 hex 编码。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import httpx

try:  # ★ 2026-11-22：CLI 同样缓存 SSLContext（与 run.py 一致）
    from .fasttls import install as _install_fasttls
    _install_fasttls()
except Exception:  # noqa: BLE001
    pass

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / "config.yaml"


def _token() -> str:
    f = ROOT / "state" / "client_token.txt"
    if not f.exists():
        sys.exit("还没有 state/client_token.txt：框架从未启动过？")
    return f.read_text(encoding="utf-8").strip()


def _base() -> str:
    import yaml
    cfg = yaml.safe_load(CONFIG.read_text(encoding="utf-8"))
    return f"http://{cfg['server']['host']}:{cfg['server']['port']}"


def call(method: str, path: str, body: dict | None = None) -> dict:
    with httpx.Client(timeout=30.0) as c:
        r = c.request(method, _base() + path, json=body,
                      headers={"Authorization": f"Bearer {_token()}"})
    try:
        return {"http": r.status_code, **r.json()}
    except Exception:  # noqa: BLE001
        return {"http": r.status_code, "text": r.text[:2000]}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="tap.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("healthz")
    sub.add_parser("stats")
    sub.add_parser("sites")
    sub.add_parser("ban-list")

    p = sub.add_parser("site"); sp = p.add_subparsers(dest="sub", required=True)
    sp.add_parser("show").add_argument("host")
    a = sp.add_parser("add")
    a.add_argument("host")
    a.add_argument("--base-url"); a.add_argument("--home-url")
    a.add_argument("--protocols", help="逗号分隔，如 chat,messages")
    a.add_argument("--models", default="*", help="逗号分隔，默认 *")
    a.add_argument("--instance", default="A")
    a.add_argument("--notes")
    # ★ 2026-10-15 用户规格：UA 可按站点覆盖；**不传就沿用全局 codex UA**。
    a.add_argument("--user-agent", dest="user_agent", help="覆盖该站点的出站 UA（默认全局 codex UA）")
    a.add_argument("--caps", help='站点能力层 JSON，如 \'{"identity":"opencode","force_stream":true}\'')

    p = sub.add_parser("account"); sp = p.add_subparsers(dest="sub", required=True)
    a = sp.add_parser("add")
    a.add_argument("host"); a.add_argument("--key", required=True)
    a.add_argument("--label"); a.add_argument("--agent", default="agent"); a.add_argument("--id")
    e = sp.add_parser("enable"); e.add_argument("credential_id"); e.add_argument("--by", default="agent"); e.add_argument("--reason", default="")
    d2 = sp.add_parser("disable"); d2.add_argument("credential_id"); d2.add_argument("--by", default="agent"); d2.add_argument("--reason", default="")
    sp.add_parser("list")
    m = sub.add_parser("models"); m.add_argument("--grouped", action="store_true")
    adr = sub.add_parser("autodisable"); adr.add_argument("--dry-run", action="store_true", default=True)

    p = sub.add_parser("ban"); sp = p.add_subparsers(dest="sub", required=True)
    sp.add_parser("list")
    r = sp.add_parser("rm"); r.add_argument("host"); r.add_argument("--by", default="agent"); r.add_argument("--reason", default="")
    b = sp.add_parser("add"); b.add_argument("host"); b.add_argument("--reason", default="")

    tc = sub.add_parser("toolcand"); tsp = tc.add_subparsers(dest="sub", required=True)
    tsp.add_parser("list")
    tcb = tsp.add_parser("ban"); tcb.add_argument("host"); tcb.add_argument("--by", default="maintainer-cron"); tcb.add_argument("--reason", default="")
    tcd = tsp.add_parser("dismiss"); tcd.add_argument("host"); tcd.add_argument("--by", default="maintainer-cron"); tcd.add_argument("--reason", default="")

    n = sub.add_parser("notices"); n.add_argument("name", nargs="?"); n.add_argument("--limit", type=int, default=20)
    tr = sub.add_parser("trace"); tr.add_argument("--force", action="store_true"); tr.add_argument("--site"); tr.add_argument("--limit", type=int, default=0); tr.add_argument("--apply", action="store_true")  # trace_force_marker
    ar = sub.add_parser("autoreg"); ar.add_argument("--site"); ar.add_argument("--force", action="store_true"); ar.add_argument("--apply", action="store_true")
    au = sub.add_parser("audit"); au.add_argument("id", nargs="?"); au.add_argument("--limit", type=int, default=10)

    args = ap.parse_args(argv)

    if args.cmd == "healthz":
        out = call("GET", "/healthz")
    elif args.cmd == "stats":
        out = call("GET", "/stats")
    elif args.cmd == "sites":
        out = call("GET", "/admin/sites")
    elif args.cmd == "ban-list":
        out = call("GET", "/admin/bans")
    elif args.cmd == "site" and args.sub == "show":
        out = call("GET", f"/admin/sites/{args.host}")
    elif args.cmd == "site" and args.sub == "add":
        protos = {k: True for k in (args.protocols.split(",") if args.protocols else ["chat"])}
        body = {"host": args.host, "protocols": protos, "models": args.models.split(","),
                "instance": args.instance}
        if args.base_url: body["base_url"] = args.base_url
        if args.home_url: body["home_url"] = args.home_url
        if args.notes: body["notes"] = args.notes
        caps = json.loads(args.caps) if getattr(args, "caps", None) else {}
        if getattr(args, "user_agent", None):
            caps["user_agent"] = args.user_agent
        if caps:
            body["caps"] = caps
        out = call("POST", "/admin/sites", body)
    elif args.cmd == "account" and args.sub == "add":
        body = {"key": args.key, "label": args.label, "added_by": args.agent}
        if args.id: body["id"] = args.id
        out = call("POST", f"/admin/sites/{args.host}/accounts", body)
    elif args.cmd == "account" and args.sub == "enable":
        out = call("POST", f"/admin/accounts/{args.credential_id}/enable", {"by": args.by, "reason": args.reason})
    elif args.cmd == "account" and args.sub == "disable":
        out = call("POST", f"/admin/accounts/{args.credential_id}/disable", {"by": args.by, "reason": args.reason})
    elif args.cmd == "account" and args.sub == "list":
        out = call("GET", "/admin/accounts")
    elif args.cmd == "models":
        out = call("GET", "/admin/models" if args.grouped else "/v1/models")
    elif args.cmd == "autodisable":
        out = call("POST", f"/admin/autodisable/run?dry_run={'1' if args.dry_run else '0'}")
    elif args.cmd == "ban" and args.sub == "list":
        out = call("GET", "/admin/bans")
    elif args.cmd == "ban" and args.sub == "rm":
        out = call("DELETE", f"/admin/unban/{args.host}", {"by": args.by, "reason": args.reason})
    elif args.cmd == "ban" and args.sub == "add":
        out = call("POST", f"/admin/ban/{args.host}", {"reason": args.reason})
    elif args.cmd == "toolcand" and args.sub == "list":
        out = call("GET", "/admin/tool_candidates")
    elif args.cmd == "toolcand" and args.sub == "ban":
        out = call("POST", f"/admin/tool_candidates/{args.host}/decide",
                   {"action": "ban", "by": args.by, "reason": args.reason})
    elif args.cmd == "toolcand" and args.sub == "dismiss":
        out = call("POST", f"/admin/tool_candidates/{args.host}/decide",
                   {"action": "dismiss", "by": args.by, "reason": args.reason})
    elif args.cmd == "notices":
        out = call("GET", f"/admin/notices/{args.name}") if args.name else call("GET", f"/admin/notices?limit={args.limit}")
    elif args.cmd == "trace":
        q = "dry_run=%s" % ("0" if args.apply else "1")
        if args.site: q += f"&site={args.site}"
        if args.limit: q += f"&limit={args.limit}"
        if getattr(args, "force", False): q += "&force=1"
        out = call("POST", f"/admin/trace/run?{q}")
    elif args.cmd == "autoreg":
        q = f"dry_run={'0' if args.apply else '1'}&force={'1' if args.force else '0'}"
        if args.site: q += f"&site={args.site}"
        out = call("POST", f"/admin/autoreg/run?{q}")
    elif args.cmd == "audit":
        out = call("GET", f"/admin/audit/{args.id}") if args.id else call("GET", f"/admin/audit?limit={args.limit}")
    else:
        ap.error("未知命令")
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if out.get("ok") or out.get("http") == 200 else 1


if __name__ == "__main__":
    raise SystemExit(main())

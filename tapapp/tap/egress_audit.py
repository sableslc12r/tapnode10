"""出口逃逸审计：**确认项目里没有任何绕过 resin 直连目标站点的代码路径**。

用户要求（2026-10-07）：确保项目不会逃逸 resin 网络代理。

做法（静态启发式 + 白名单）：
  - 扫项目 .py 里的出站调用（httpx./requests./urllib.request/curl），
    同一逻辑行（含续行）里**没有** proxy= / -x / --proxy / proxy_url 的，标为可疑；
  - 白名单（允许直连，因为它们不是「目标站点」）：
      * 127.0.0.1 / localhost（框架自身、JEV 本地代理 18791）
      * 10.64.0.17:9210（Hermes Browser Manager 管理面）
      * api.ipify.org 且出现在 local_ip()/exit_ip() 里（用于「本机 IP 对照」，本身即探针）
      * cloudflare / api.cloudflare.com（CF API，属基础设施）
  - 返回违例清单；exit 0 = 干净，1 = 有可疑项（需人工确认）

用法：python3 -m tap.egress_audit [--json]
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PATTERNS = [
    ("httpx", re.compile(r"httpx\.(?:get|post|put|delete|request|stream|Client|AsyncClient)\s*\(")),
    ("requests", re.compile(r"requests\.(?:get|post|put|delete|request)\s*\(")),
    ("urllib", re.compile(r"urllib\.request\.(?:urlopen|Request|urlretrieve)\s*\(")),
    ("curl", re.compile(r"\bcurl\b")),
    # 邮箱基础设施（agent 自有 Gmail 收码）也要登记，避免出现「没人看得见」的直连
    ("imaplib", re.compile(r"imaplib\.IMAP4(?:_SSL)?\s*\(")),
    ("smtplib", re.compile(r"smtplib\.SMTP(?:_SSL)?\s*\(")),
]
ALLOW_HINTS = ("127.0.0.1", "localhost", "10.64.0.17:9210", "api.ipify.org",
               "api.cloudflare.com", "cloudflare.com",
               # agent 自有邮箱的收发信（基础设施，不是目标站点）
               "imap.gmail.com", "smtp.gmail.com")
PROXY_HINTS = ("proxy=", "proxies=", "-x ", "--proxy", "proxy_url", "proxies[", "proxy=")
SKIP_FILES = {"tap/egress_audit.py", "tap/browsercheck.py"}   # 自证/门禁自身必然直连探针

# 明确白名单：这些模块的出站调用**按设计不是「目标站点」流量**，允许直连（每条都要写理由）。
# ⚠️ 2026-10-09 教训：`tap/egress.py` 曾以「proxy 在每次请求上按 session 传入」为由被白名单，
#    而该理由**是错的** —— httpx(0.28) 的 `client.get(url, proxy=...)` 直接 TypeError，
#    真实代码反而漏传 proxy → 726 次首页探针从真实 IP 直连目标站，静态审计全程 0 违例（盲区）。
#    **规则：白名单理由必须能从代码里逐字验证；「按请求传 proxy」这种说法先拿 httpx 版本试过再写。**
MODULE_ALLOW = {
    "tap/cli.py": "只调框架自身 API（127.0.0.1:19113，URL 来自 config 常量）",
    "tap/mailbox.py": "邮箱基础设施：TempEmail 内网 10.64.0.1:21003 + agent 自有 Gmail(IMAP/SMTP) + 临时邮箱目录 hiomail.com/22.do（第三方**收信**基础设施，非 AI 目标站点；2026-10-16 加）",
    "tap/jev.py": "JEV 本地代理 127.0.0.1:18791（本地服务，必须直连）",
    "tap/crossjudge.py": "跨站模型互审：只调 tap 自身 gateway 127.0.0.1:19113（内部入口，不触达目标站点；URL 由 cfg server.port 拼出）",
    # state/_in 运维脚本：大部分只调「本地框架 API/浏览器控制面/CF API」，由 ALLOW_HINTS 兜住；
    # 下面这条是**唯一**已知的直连对照，且已改成显式开关（默认不发）。
    "state/_in/diag_resin.py": "resin vs 本机出口的人工对照脚本；直连分支已用 DIAG_ALLOW_DIRECT=1 显式开关门住",
}
SKIP_FILES = SKIP_FILES | set(MODULE_ALLOW)


def _logical_lines(text: str):
    """把括号未闭合的续行合并成一条逻辑语句（粗粒度）。"""
    buf, start = "", 0
    for i, line in enumerate(text.splitlines(), 1):
        if not buf:
            start = i
        buf += " " + line.strip()
        if buf.count("(") <= buf.count(")") and buf.count("[") <= buf.count("]"):
            yield start, buf.strip()
            buf = ""


# 内网主机前缀（与 cron 契约 §A00 的「内网豁免」一致）：这些地址不是目标站点。
_INTERNAL_HOST_RE = re.compile(
    r"^(?:localhost|127\.|10\.|100\.64\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)"
)
# 模块级常量：`NAME = "..."` 或 `NAME = os.environ.get("ENV", "...")`（默认值）
_MODULE_CONST_RE = re.compile(
    r'^([A-Z][A-Z0-9_]{1,40})\s*=\s*(?:os\.environ\.get\(\s*"[^"]*"\s*,\s*"([^"]+)"\s*\)|"([^"]+)")',
    re.M,
)


def _module_internal_consts(text: str) -> dict[str, str]:
    """收集「模块级常量 → 内网基址」的映射（值里是内网 IP/localhost 才算）。

    ★ 2026-10-24（r372）加：`sites/*/register.py` 常写 `MGR = os.environ.get("BROWSER_MGR",
    "http://10.64.0.17:9210")` 再 `httpx.get(f"{MGR}/slots")` —— 逻辑行里只有变量名，
    静态启发式看不见内网 IP → 一片假阳性（backboard.io 一次 4 条）。
    这里做**最小常量解析**：只有当常量值本身是内网地址时才放行（外部基址照样会被报出来）。
    """
    out: dict[str, str] = {}
    for m in _MODULE_CONST_RE.finditer(text):
        name = m.group(1)
        val = m.group(2) or m.group(3) or ""
        host = val.split("://", 1)[1] if "://" in val else val
        host = host.split("/", 1)[0]
        if name and host and _INTERNAL_HOST_RE.match(host):
            out[name] = val
    return out


def audit() -> tuple[list[dict], list[dict]]:
    """返回 (可疑直连, 经模块常量解析判为内网而跳过的项)。"""
    bad: list[dict] = []
    resolved: list[dict] = []
    for p in sorted(ROOT.rglob("*.py")):
        rel = str(p.relative_to(ROOT))
        # ★ 2026-10-10：原来这里整片跳过 state/ → 该目录下的运维脚本成了审计盲区
        #   （实测 diag_resin.py 里就躺着一条从真实 IP 直连目标站的对照请求）。
        if "__pycache__" in rel or rel in SKIP_FILES:
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        consts = _module_internal_consts(text)
        for lineno, line in _logical_lines(text):
            for name, pat in PATTERNS:
                if not pat.search(line):
                    continue
                if any(h in line for h in ALLOW_HINTS):
                    continue
                if any(h in line for h in PROXY_HINTS):
                    continue
                hit_const = next(
                    (c for c in consts if re.search(rf"\b{c}\b", line)), None
                )
                if hit_const:
                    resolved.append(
                        {"file": rel, "line": lineno, "kind": name,
                         "const": hit_const, "value": consts[hit_const], "code": line[:220]}
                    )
                    continue
                # state/ 下的运维脚本大量用 f"{B}/admin/..." 这种**变量基址**调本地框架 API /
                # 浏览器控制面（静态看不出是 127.0.0.1 / 10.64.0.17）→ 会产生一片假阳性。
                # 这里对 state/ 只报「语句里显式出现外部 http(s) URL」的（= 真正的直连风险形态，
                # 例：曾经 `urllib.request.urlopen('https://<目标站>/')`）。
                if rel.startswith("state/") and not re.search(r"https?://[A-Za-z0-9.\-]+", line):
                    continue
                bad.append({"file": rel, "line": lineno, "kind": name, "code": line[:220]})
    return bad, resolved


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    bad, resolved = audit()
    if args.json:
        print(json.dumps({"ok": not bad, "violations": bad,
                          "resolved_internal_consts": resolved}, ensure_ascii=False, indent=2))
    else:
        print(f"[egress-audit] 扫描 {ROOT} —— 可疑直连 {len(bad)} 处")
        for b in bad:
            print(f"   ⚠️ {b['file']}:{b['line']} ({b['kind']}) {b['code']}")
        for r in resolved:
            print(f"   ↪ 内网常量解析放行 {r['file']}:{r['line']} ({r['kind']}) "
                  f"{r['const']}={r['value']}")
        print("   结论:", "✅ 未发现疑似逃逸 resin 的直连" if not bad
              else "❌ 有可疑直连，请人工确认是否必须走 resin")
    return 0 if not bad else 1


if __name__ == "__main__":
    raise SystemExit(main())

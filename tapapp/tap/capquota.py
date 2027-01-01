"""从 captcha-quota-radar（cap cron）台账的 free_grant 账号取额度解 hCaptcha。

数据流（依赖方向 tap → cap：tap 主动拉取 cap 台账）：
  Hermes 本机 captcha-quota-radar 台账（ledger.db）
    → tap 侧 token-replenish-health-rules/scripts/pull_cap_grants.py 生成
      state/cap_grants.json + state/cap_creds/*.json（0600）
    → 本模块按台账挑 active/free_grant 且有可用余额的账号，调用对应 solver。

注册脚本用法：
    from tap.capquota import solve_hcaptcha
    tok, ua = solve_hcaptcha(sitekey, "https://site/signup", proxy_url=eg.proxy_url(sid))
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
GRANTS = ROOT / "state" / "cap_grants.json"
SPENDS = ROOT / "state" / "cap_spends.jsonl"
_LOCK = threading.Lock()
BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

# platform → adapter（只启用实测能解 hCaptcha 的 free_grant 平台）
SOLVERS = {"NoneCap": "nonecap"}
PREFERENCE = ["NoneCap"]


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def load_grants() -> list[dict]:
    try:
        data = json.loads(GRANTS.read_text(encoding="utf-8"))
        return list(data.get("accounts") or [])
    except Exception:  # noqa: BLE001
        return []


def usable_solves(a: dict) -> int:
    """与 capradar.budget 同口径：只花 free_grant，保留 1/3 水位。"""
    if a.get("kind") != "free_grant" or a.get("status") != "active":
        return 0
    if a.get("platform") not in SOLVERS:
        return 0
    bal = a.get("balance")
    try:
        cost = int(a.get("cost_per_solve") or 0)
    except Exception:  # noqa: BLE001
        return 0
    if not isinstance(bal, int) or cost <= 0:
        return 0
    return max(0, (bal * 2 // 3) // cost)


def pick_account(min_solves: int = 1) -> dict | None:
    accs = [a for a in load_grants() if usable_solves(a) >= min_solves]
    if not accs:
        return None
    accs.sort(key=lambda a: (PREFERENCE.index(a["platform"]) if a["platform"] in PREFERENCE else 99,
                             -usable_solves(a)))
    return accs[0]


def _cred_path(a: dict) -> Path | None:
    rel = str(a.get("cred_file") or "").strip()
    if not rel:
        return None
    p = (ROOT / "state" / rel).resolve()
    try:
        p.relative_to((ROOT / "state").resolve())
    except Exception:  # noqa: BLE001
        return None
    return p


def _reserve(a: dict, units: int, ref: str) -> None:
    """先扣本地快照余额，防止同步间隔内超花；真实余额由下一轮 balance-sync 校准。"""
    if units <= 0:
        return
    with _LOCK:
        try:
            data = json.loads(GRANTS.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return
        for x in data.get("accounts") or []:
            if x.get("platform") == a.get("platform") and x.get("label") == a.get("label"):
                bal = x.get("balance")
                if isinstance(bal, int):
                    x["balance"] = max(0, bal - units)
                x["balance_at"] = _now()
        tmp = GRANTS.with_suffix(".json.tmp")
        try:
            tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
            os.replace(tmp, GRANTS)
        except Exception:  # noqa: BLE001
            pass
        try:
            with SPENDS.open("a", encoding="utf-8") as f:
                f.write(json.dumps({"ts": _now(), "platform": a.get("platform"),
                                    "label": a.get("label"), "units": units, "ref": ref},
                                   ensure_ascii=False) + "\n")
        except Exception:  # noqa: BLE001
            pass


def _solve_nonecap(cred: dict, sitekey: str, url: str, proxy_url: str | None,
                   timeout: float) -> tuple[str | None, str | None]:
    key = str(cred.get("api_key") or "").strip()
    if not key:
        return None, None
    kw: dict = {"timeout": timeout}
    if proxy_url:
        kw["proxy"] = proxy_url
    with httpx.Client(**kw) as hc:
        r = hc.post(
            "https://api.nonecap.com/v1/solves?wait=60",
            json={"type": "hcaptcha", "sitekey": sitekey, "url": url},
            headers={"Authorization": "Bearer " + key, "User-Agent": BROWSER_UA,
                     "Content-Type": "application/json"},
        )
    if r.status_code != 200:
        return None, None
    try:
        d = r.json()
    except Exception:  # noqa: BLE001
        return None, None
    tok = d.get("token")
    if d.get("status") != "solved" or not tok:
        return None, None
    return str(tok), d.get("user_agent")


def solve_hcaptcha(sitekey: str, url: str, proxy_url: str | None = None,
                   timeout: float = 120, min_solves: int = 1) -> tuple[str | None, str | None]:
    """从 cap 台账挑 free_grant 账号解 hCaptcha，返回 (token, user_agent)。"""
    a = pick_account(min_solves=min_solves)
    if not a:
        return None, None
    cp = _cred_path(a)
    if not cp or not cp.is_file():
        return None, None
    try:
        cred = json.loads(cp.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None, None
    if a.get("platform") == "NoneCap":
        tok, ua = _solve_nonecap(cred, sitekey, url, proxy_url, timeout)
        if not tok:
            return None, None
        _reserve(a, int(a.get("cost_per_solve") or 11), f"tap:{url[:80]}")
        return tok, ua
    return None, None

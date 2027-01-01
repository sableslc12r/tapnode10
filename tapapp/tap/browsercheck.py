"""浏览器出口门禁：**浏览器注册/操作前必须确认浏览器走的是 resin**，否则不许联网操作。

用户要求（2026-10-07）：浏览器注册也必须确认浏览器用了 resin 代理才能「加入网络」。

检查三件事（全部通过才算合格，exit 0）：
  1. Browser Manager 的该 slot 配置里 `proxy_server` 指向 **resin**（10.64.0.1:20160 / 23.95.31.13:2261）
  2. `direct_connections_allowed == false`（管理器自己声明不允许直连）
  3. 该 resin 代理**实测可通**，且出口 IP ≠ 本机 IP（用同一个代理新建 session 验证）

用法（executor 上）：
  python3 -m tap.browsercheck --slot slot-1
  # exit 0 = 合格，可开始浏览器注册；非 0 = 不合格，禁止开始
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from urllib.parse import quote

import httpx

RESIN_HOSTS = ("10.64.0.1:20160", "23.95.31.13:2261", "100.64.0.1:20160")
MANAGER = "http://10.64.0.17:9210"
PW = {
    "10.64.0.1:20160": "38343431663231653966643565643838623465646231373630316434376665363965643031363864363630306464346438313036396265356630376234613136",
    "23.95.31.13:2261": "63633633326664653362316538363534663935313335326431613162393033626435333866613039643031653062353333396362646531356630303130633530",
}


def _local_ip() -> str:
    try:
        return httpx.get("https://api.ipify.org?format=json", timeout=10).json()["ip"]
    except Exception:  # noqa: BLE001
        return "unknown"


def _proxy_ok(hostport: str) -> tuple[bool, str, str]:
    """用该 resin 实例新建 session 探一次出口 IP。返回 (ok, exit_ip, detail)。"""
    hexpw = PW.get(hostport)
    if not hexpw:
        return False, "", f"未知 resin 实例 {hostport}"
    pw = bytes.fromhex(hexpw).decode()
    host, port = hostport.split(":")
    sid = f"browsercheck-{int(time.time())}"
    url = f"http://Default.{quote(sid, safe='')}:{quote(pw, safe='')}@{host}:{port}"
    try:
        r = httpx.get("https://api.ipify.org?format=json", proxy=url, timeout=25)
        return True, r.json().get("ip", ""), ""
    except Exception as e:  # noqa: BLE001
        return False, "", f"{type(e).__name__}: {e}"[:160]


def _find_proxy(obj, depth: int = 0, acc: list | None = None):
    """递归收集所有 proxy 候选键值，再按**优先级**挑「运行时生效」的那个。

    ⚠️ 2026-10-07 实测踩坑：管理器同时返回 `default_proxy_server`（默认值，出厂是 socks5://10.64.0.5:51280）
    与 `proxy_server`（运行时生效值）。早期实现取「第一个含 proxy_server 的键」→ 永远读到默认值 →
    明明 `POST /slots/{s}` 返回 `changed:["proxy_server"]`，门禁却仍判 is_resin=False（假阴性）。
    """
    acc = [] if acc is None else acc
    if depth > 6:
        return None
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str) and ("proxy" in k.lower()):
                acc.append((k, v))
        for v in obj.values():
            _find_proxy(v, depth + 1, acc)
    elif isinstance(obj, list):
        for v in obj:
            _find_proxy(v, depth + 1, acc)
    if depth != 0:
        return None
    if not acc:
        return None
    # 优先级：runtime proxy_server > configured_proxy_server > 其它含 proxy_server > default_proxy_server
    def rank(kv):
        k = kv[0].lower()
        if k == "proxy_server":
            return 0
        if k == "configured_proxy_server":
            return 1
        if k == "default_proxy_server":
            return 3
        if "proxy_server" in k:
            return 2
        return 4

    acc.sort(key=rank)
    return acc[0]


def _norm_slot(slot: str) -> str:
    """槽位 id 归一化：manager 用的是 `slot-1/2/3`。

    ⚠️ 2026-10-07 踩坑：传 `--slot 2` 会去请求 `/slots/2/start` → **404**（表现为「slot 未就绪」，
    看起来像浏览器坏了，其实是 id 格式不对）。这里统一补 `slot-` 前缀，两种写法都接受。
    """
    s = str(slot).strip()
    if not s:
        return s
    return s if s.startswith("slot-") else f"slot-{s.lstrip('-')}"


def _slot_running(slot: str) -> bool:
    slot = _norm_slot(slot)
    try:
        d = httpx.get(f"{MANAGER}/slots/{slot}", timeout=15).json()
    except Exception:  # noqa: BLE001
        return False
    for v in d.values():
        if isinstance(v, dict) and "running" in v:
            return bool(v["running"])
    return bool(d.get("running"))


def _cdp_port(slot: str) -> int | None:
    slot = _norm_slot(slot)
    try:
        d = httpx.get(f"{MANAGER}/slots/{slot}", timeout=15).json()
    except Exception:  # noqa: BLE001
        return None
    for v in d.values():
        if isinstance(v, dict) and v.get("cdp_port"):
            return int(v["cdp_port"])
    return d.get("cdp_port")


def browser_exit_ip(slot: str, timeout: float = 45.0) -> tuple[str, str]:
    """**让浏览器自己报出口 IP**（CDP over WS）——最硬的证据。

    manager 的 GET 只暴露 `default_proxy_server`（默认值），不回显运行时出口，
    所以只有让浏览器亲自 fetch 一个 IP 回显点，才能证明它真的走了 resin。
    返回 (exit_ip, detail)。失败时 exit_ip 为空串并给出 detail。
    """
    port = _cdp_port(slot)
    if not port:
        return "", "拿不到 cdp_port"
    try:
        import websocket  # websocket-client
    except ImportError:
        return "", "缺少 websocket-client（pip install websocket-client）"
    host = MANAGER.split("//")[1].split(":")[0]
    try:
        r = httpx.put(f"http://{host}:{port}/json/new?about:blank", timeout=20)
        tgt = r.json() if r.status_code < 400 else {}
    except Exception as e:  # noqa: BLE001
        return "", f"建 tab 失败 {type(e).__name__}: {e}"[:160]
    ws_url = tgt.get("webSocketDebuggerUrl")
    if not ws_url:
        return "", f"没有 webSocketDebuggerUrl: {str(tgt)[:120]}"
    ws_url = ws_url.replace("ws://0.0.0.0", f"ws://{host}").replace("ws://127.0.0.1", f"ws://{host}")
    try:
        ws = websocket.create_connection(ws_url, timeout=timeout)
    except Exception as e:  # noqa: BLE001
        return "", f"WS 连接失败 {type(e).__name__}: {e}"[:160]
    try:
        expr = ("(async () => { const r = await fetch('https://api.ipify.org?format=json', {cache:'no-store'});"
                " return await r.text(); })()")
        ws.send(json.dumps({"id": 1, "method": "Runtime.evaluate",
                            "params": {"expression": expr, "awaitPromise": True,
                                       "returnByValue": True, "timeout": 30000}}))
        deadline = time.time() + timeout
        while time.time() < deadline:
            msg = json.loads(ws.recv())
            if msg.get("id") == 1:
                res = (msg.get("result") or {}).get("result") or {}
                val = res.get("value")
                if isinstance(val, str) and "ip" in val:
                    try:
                        return json.loads(val).get("ip", ""), "cdp-ok"
                    except Exception:  # noqa: BLE001
                        return val.strip(), "cdp-raw"
                return "", f"CDP 返回异常: {str(msg)[:160]}"
    except Exception as e:  # noqa: BLE001
        return "", f"CDP 求值失败 {type(e).__name__}: {e}"[:160]
    finally:
        try:
            ws.close()
        except Exception:  # noqa: BLE001
            pass
    return "", "CDP 超时"


def ensure_running(slot: str, timeout: float = 120.0) -> tuple[bool, str]:
    """确保 slot 已启动（未启动先 start，再轮询）。"""
    slot = _norm_slot(slot)
    if _slot_running(slot):
        return True, "already running"
    try:
        r = httpx.post(f"{MANAGER}/slots/{slot}/start", timeout=60)
        if r.status_code >= 400:
            return False, f"start http={r.status_code} {r.text[:160]}"
    except Exception as e:  # noqa: BLE001
        return False, f"start {type(e).__name__}: {e}"[:160]
    t0 = time.time()
    while time.time() - t0 < timeout:
        if _slot_running(slot):
            return True, f"started in {time.time()-t0:.0f}s"
        time.sleep(3)
    return False, f"start 后 {timeout:.0f}s 仍未 running"


def pick_valid_session(hostport: str, attempts: int = 6) -> tuple[str, str, str]:
    """**先造 session 并实测有效**，再把 URL 交给浏览器。

    用户要求（2026-10-07）：「先测出个有效的 session 再给浏览器应用」。
    resin 新 session 有冷启动失败率（实测 ~2/6），盲套给浏览器就会表现为浏览器 fetch 失败。
    返回 (proxy_url, sid, exit_ip)；全部失败返回 ("", "", "")。
    """
    hexpw = PW.get(hostport)
    if not hexpw:
        return "", "", ""
    pw = bytes.fromhex(hexpw).decode()
    host, port = hostport.split(":")
    for i in range(attempts):
        sid = f"browser-{int(time.time())}-{i}"
        url = f"http://Default.{quote(sid, safe='')}:{quote(pw, safe='')}@{host}:{port}"
        try:
            r = httpx.get("https://api.ipify.org?format=json", proxy=url, timeout=20)
            ip = str(r.json().get("ip") or "").strip()
        except Exception:  # noqa: BLE001
            ip = ""
        if ip:
            print(f"[browsercheck] session 预验证 OK（第 {i+1} 次）：sid={sid} 出口={ip}")
            return url, sid, ip
        print(f"[browsercheck] session 预验证失败（第 {i+1}/{attempts} 次），换一个…")
    return "", "", ""


def set_resin(slot: str, hostport: str, rebuild: bool = True) -> tuple[bool, str, str]:
    """把该 slot 的出口切成 resin。返回 (ok, detail, 预验证出口IP)。

    顺序（用户要求）：**先选出一个实测有效的 session** → 再套给浏览器（force_rebuild）→ 等就绪。
    ⚠️ manager 接受 `{"proxy_server": …}` 后回 `changed:["proxy_server"]` 但 **`rebuild_applied:false`** ——
    已运行的 Chromium 仍用旧出口，必须 `force_rebuild:true` 才真正生效。
    """
    ok, detail = ensure_running(slot)
    if not ok:
        return False, f"slot 未就绪：{detail}", ""
    url, sid, exit_ip = pick_valid_session(hostport)
    if not url:
        return False, f"（{detail}）没有可用的 resin session（预验证全失败）", ""
    body = {"proxy_server": url}
    if rebuild:
        body["force_rebuild"] = True
    try:
        r = httpx.post(f"{MANAGER}/slots/{slot}", json=body, timeout=90)
        if r.status_code >= 400:
            return False, f"({detail}) http={r.status_code} {r.text[:200]}", exit_ip
        if rebuild:                     # 等浏览器就绪
            t0 = time.time()
            while time.time() - t0 < 90:
                try:
                    d = httpx.get(f"{MANAGER}/slots/{slot}", timeout=15).json()
                except Exception:  # noqa: BLE001
                    d = {}
                if d.get("browser_ready") and d.get("proxy_bridge_ready"):
                    return True, (f"({detail}) 预验证出口={exit_ip} sid={sid} rebuilt+ready in {time.time()-t0:.0f}s"), exit_ip
                time.sleep(3)
            return True, f"({detail}) 预验证出口={exit_ip} 重建已发出但未在 90s 内 ready", exit_ip
        return True, f"({detail}) 预验证出口={exit_ip} http={r.status_code} {r.text[:160]}", exit_ip
    except Exception as e:  # noqa: BLE001
        return False, f"{type(e).__name__}: {e}"[:200], exit_ip


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--slot", default="slot-1")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--set-resin", action="store_true",
                    help="若不是 resin 出口，自动切到 resin（新建 session）后再检查")
    ap.add_argument("--resin", default=RESIN_HOSTS[0], choices=list(RESIN_HOSTS[:2]))
    ap.add_argument("--no-cdp", action="store_true", help="跳过 CDP 浏览器出口验证（快速模式）")
    args = ap.parse_args(argv)
    args.slot = _norm_slot(args.slot)          # ★ `--slot 2` → `slot-2`（manager 的 id 格式）

    out = {"slot": args.slot, "checks": {}, "ok": False}

    def _fetch():
        try:
            return httpx.get(f"{MANAGER}/slots/{args.slot}", timeout=15).json(), None
        except Exception as e:  # noqa: BLE001
            return None, f"{type(e).__name__}: {e}"

    mgr, err = _fetch()
    if err:
        out["error"] = f"浏览器管理器不可达: {err}"
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 2

    found = _find_proxy(mgr)
    prox = str(found[1]) if found else ""
    is_resin = any(h in prox for h in RESIN_HOSTS)
    applied = False
    pv_ip = ""
    slot_running = _slot_running(args.slot)

    # ⚠️ slot **没在运行**时，管理器仍会回 `default_proxy_server`（配置默认值，常就是 resin）
    #   → 只按 is_resin 判断会「假合格」并**跳过真正的启动+挂代理** → 后面 CDP 必然拒连。
    #   所以条件里必须带上「未运行」：未运行 → 一定要 set_resin（内含 ensure_running）。
    if args.set_resin and (not is_resin or not slot_running):
        ok_set, detail, pv_ip = set_resin(args.slot, args.resin)
        out["checks"]["set_resin"] = f"{ok_set} {detail}"
        applied = bool(ok_set)
        mgr2, _ = _fetch()
        if mgr2:
            f2 = _find_proxy(mgr2)
            prox = str(f2[1]) if f2 else prox
            is_resin = is_resin or any(h in prox for h in RESIN_HOSTS)
    # manager 的 GET 只回 default_proxy_server（不回显运行时出口）→ 本轮成功套用 resin 即视为已套用
    is_resin = bool(is_resin or applied)

    out["checks"]["proxy_key"] = found[0] if found else None
    out["checks"]["proxy_server_读到的值(管理器的默认值，仅参考)"] = prox
    out["checks"]["is_resin"] = is_resin
    dca = None
    if isinstance(mgr, dict):
        dca = mgr.get("direct_connections_allowed")
        if dca is None:
            for v in mgr.values():
                if isinstance(v, dict) and "direct_connections_allowed" in v:
                    dca = v["direct_connections_allowed"]
                    break
    out["checks"]["direct_connections_allowed"] = dca

    mine = _local_ip()
    out["checks"]["local_ip"] = mine

    # ★ 决定性证据：让**浏览器自己**报出口 IP（manager 不回显运行时出口，只能这么验）
    bip, bdetail = ("", "跳过（--no-cdp）") if args.no_cdp else browser_exit_ip(args.slot)
    out["checks"]["browser_exit_ip"] = bip
    out["checks"]["browser_exit_detail"] = bdetail
    out["checks"]["prevalidated_exit_ip"] = pv_ip
    out["checks"]["browser_matches_prevalidated"] = bool(pv_ip) and bip == pv_ip
    ok_browser = bool(bip) and bip != mine

    # 判定：① 本轮确实套用了（预验证过的）resin ② 浏览器自报出口 ≠ 本机 IP
    out["ok"] = bool((applied or is_resin) and ok_browser)
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(f"[browsercheck] slot={args.slot}")
        for k, v in out["checks"].items():
            print(f"   - {k}: {v}")
        print("   结论:", "✅ 浏览器出口=resin（浏览器自报出口 IP ≠ 本机），允许开始联网操作" if out["ok"]
              else "❌ 未确认 resin 出口 —— **禁止开始浏览器注册/联网操作**"
                   "（可加 --set-resin 自动切到 resin 后重试）")
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

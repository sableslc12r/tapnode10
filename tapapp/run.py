#!/usr/bin/env python3
"""token自动补充协议 · 框架入口。

启动顺序（硬约束）：
  1. 环境守卫：不在 executor 就直接拒绝并提示进入 executor
  2. 文件锁 state/framework.lock（flock 实测跨容器互斥）
  3. 端口绑定 127.0.0.1:<port>（第二重防重复启动）
  4. 起 aiohttp 服务 + 出口会话刷新循环 + JEV 客户端
"""
from __future__ import annotations

import asyncio
import fcntl
import logging
import os
import secrets
import signal
import socket
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

# ★ 2026-11-22：缓存 SSLContext —— httpx 每 new 一个 AsyncClient 就 create_default_context()
#   （实测 72.9ms/次，py-spy 采样占 CPU self time 81.5%，出口池测活 + 每请求各建一次）
try:
    from tap.fasttls import install as _install_fasttls
    _install_fasttls()
except Exception:  # noqa: BLE001
    pass

from tap.config import detect_env, load_config, require_executor  # noqa: E402

# ⚠️ 环境守卫必须早于任何重依赖 import（aiohttp 等只在 executor 上装）。
#    否则在 Hermes 环境执行会先抛 ModuleNotFoundError，掩盖真正的提示。
require_executor(force="--force" in sys.argv)

from tap import admin as admin_mod          # noqa: E402
from tap.egress import SessionManager       # noqa: E402
from tap.gateway import Gateway             # noqa: E402
from tap.jev import JevClient               # noqa: E402
from tap.notices import Notices             # noqa: E402
from tap.store import AuditStore, Registry  # noqa: E402

from aiohttp import web                     # noqa: E402

LOG_FMT = "%(asctime)s %(levelname)s %(name)s %(message)s"


def setup_logging(verbose: bool = False) -> None:
    handlers = [logging.StreamHandler(sys.stdout)]
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO, format=LOG_FMT, handlers=handlers)


def ensure_token(cfg: dict, root: Path) -> str:
    tok_hex = cfg["server"].get("auth_token_hex") or ""
    if not tok_hex:
        raw = secrets.token_bytes(32)
        tok_hex = raw.hex()
        cfg["server"]["auth_token_hex"] = tok_hex
        # 只替换该行，保留 config.yaml 注释
        p = root / "config.yaml"
        txt = p.read_text(encoding="utf-8")
        txt = txt.replace('auth_token_hex: ""', f'auth_token_hex: "{tok_hex}"')
        p.write_text(txt, encoding="utf-8")
    tok = bytes.fromhex(tok_hex[4:]).decode() if tok_hex.startswith("hex:") else tok_hex
    (root / "state").mkdir(exist_ok=True)
    f = root / "state" / "client_token.txt"
    f.write_text(tok + "\n", encoding="utf-8")
    os.chmod(f, 0o600)
    return tok


def acquire_lock(root: Path):
    lock_path = root / "state" / "framework.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(lock_path, "a+")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(f"❌ 已有实例在运行（文件锁 {lock_path} 被占用）。\n"
              f"   查状态：bash bin/status.sh　停止：bash bin/stop.sh", file=sys.stderr)
        raise SystemExit(4)
    fh.seek(0)
    fh.truncate()
    fh.write(f"pid={os.getpid()} env={detect_env()} ts={time.time()}\n")
    fh.flush()
    return fh


def port_free(host: str, port: int) -> bool:
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()


async def amain(args) -> int:
    setup_logging(args.verbose)
    log = logging.getLogger("tap")
    root = ROOT
    cfg = load_config(root / "config.yaml")
    require_executor(force=args.force)
    log.info("env=%s", detect_env())

    ensure_token(cfg, root)
    lock = acquire_lock(root)  # noqa: F841  持有到进程结束
    host, port = cfg["server"]["host"], int(cfg["server"]["port"])
    # ★ 2026-11-02：主监听（loopback）之外，额外绑内网地址（wg0 / tailscale0）。
    #   公网 eth0 永不监听 → 对外仍只有 cloudflared named tunnel 一条入口。
    #   额外地址采用「尽力绑定 + 最多 ~2 分钟重试」：内网网卡比本服务晚就绪时
    #   不得拖垮主监听，否则会把经 tunnel 的正常流量一起带死。
    extra_hosts = [str(h).strip() for h in (cfg["server"].get("extra_hosts") or [])
                   if str(h).strip() and str(h).strip() != host]
    if not port_free(host, port):
        print(f"❌ 端口 {host}:{port} 已被占用（第二重防重复启动）。", file=sys.stderr)
        raise SystemExit(5)
    log.info("lock ok, port %s:%s free（内网额外绑定：%s）", host, port,
             ",".join(extra_hosts) or "无")

    state = root / "state"
    reg = Registry(state / "health.db")
    audit = AuditStore(state / "audit.db")
    notices = Notices(root)                     # 通知（Agent 读）；笔记本已合并到这里

    def _notice_sink(rec: dict) -> None:
        """2026-12-27：通知同时写进共享库。
        异地节点只把通知写在自己的本机文件里，维护 cron 在 Green 读不到 → 统一落库 notice 表。"""
        try:
            reg.w.run(lambda c: c.execute(
                "insert into notices(ts,kind,severity,site,title,file,body,source,created)"
                " values(?,?,?,?,?,?,?,?,?)",
                (rec.get("ts"), rec.get("kind"), rec.get("severity"), rec.get("site"),
                 rec.get("title"), rec.get("file"), rec.get("body"), rec.get("source"),
                 time.time())))
        except Exception as e:  # noqa: BLE001
            log.warning("notice 落库失败：%s", e)

    notices.set_sink(_notice_sink, source=socket.gethostname())
    jev = JevClient(cfg)
    await jev.start()
    sessions = SessionManager(cfg,
                              sites_provider=reg.list_sites,
                              creds_provider=reg.credentials_for)
    gw = Gateway(cfg, reg, audit, sessions, jev, notices)

    app = web.Application(client_max_size=64 * 1024 * 1024)
    app.add_routes([
        web.post("/v1/chat/completions", lambda r: gw.handle(r, "chat")),
        web.post("/v1/responses", lambda r: gw.handle(r, "responses")),
        web.post("/v1/messages", lambda r: gw.handle(r, "messages")),
    ])
    started_at = time.time()
    admin_mod.register(app, cfg=cfg, reg=reg, audit=audit, sessions=sessions, jev=jev,
                       notices=notices, gw=gw, started_at=started_at, notebooks_root=root)

    async def prune_loop():
        from tap import autodisable as ad
        next_ad = 0.0
        while True:
            try:
                ad_cfg = cfg.get("auto_disable") or {}
                # 健康事件要保留到「评估回看窗」那么久，否则自动禁用判据看不到足够历史
                retain = max(float(cfg["health"]["window_hours"]),
                             float(ad_cfg.get("lookback_hours") or 0))
                await asyncio.to_thread(reg.prune_health, retain)
                # 审计：按条数只留最近 N 条（默认 1000），并按天兜底
                keep = int((cfg.get("audit") or {}).get("retain_rows", 0) or 0)
                if keep:
                    removed = await asyncio.to_thread(audit.purge_keep_last, keep)
                    if removed:
                        log.info("审计清理：删除 %d 条，保留最近 %d 条", removed, keep)
                await asyncio.to_thread(audit.purge_old, cfg["audit"]["retain_days"])
                if ad_cfg.get("enabled") and time.time() >= next_ad:
                    acts = await asyncio.to_thread(ad.evaluate, reg, ad_cfg, notices, False)
                    # 站级禁用：站内所有模型 24h 健康度都 ≤ 阈值 → 禁整站
                    sites = await asyncio.to_thread(ad.evaluate_sites, reg, ad_cfg, cfg["health"], notices, False)
                    next_ad = time.time() + float(ad_cfg.get("check_interval_seconds", 600))
                    if acts:
                        log.warning("auto-disable 命中 %d 个账号: %s", len(acts),
                                    [a["credential_id"] for a in acts])
                    if sites:
                        log.warning("站级禁用命中: %s", [a["site"] for a in sites])
            except Exception as e:  # noqa: BLE001
                log.warning("prune/auto-disable failed: %s", e)
            await asyncio.sleep(60)

    async def autoreg_loop():
        """自动补号 + 熔断（用户需求）：站点可用账号不足 / 禁用账号超阈值 → 注册新号；
        连续注册失败或新号立刻不可用达阈值 → 禁用整站 + 写通知给 Agent。"""
        from tap import autoreg as areg
        if not (cfg.get("auto_register") or {}).get("enabled"):
            log.info("auto_register 未启用，跳过补号循环")
            return
        led = areg.RegLedger(reg)
        interval = float(cfg["auto_register"].get("check_interval_seconds", 900))
        while True:
            try:
                acts = await areg.run_cycle(reg, cfg, root, notices, cfg["health"], led)
                if acts:
                    log.info("autoreg 本轮动作: %s", [a.get("site") for a in acts])
            except Exception as e:  # noqa: BLE001
                log.warning("autoreg cycle failed: %s", e)
            await asyncio.sleep(interval)

    async def checkin_loop():
        """自动签到（用户要求）：站点有 checkin.py 就按 checkin.interval_hours 周期签。"""
        from tap import autoreg as areg
        from tap import checkin as ck
        if not (cfg.get("checkin") or {}).get("enabled"):
            log.info("checkin 未启用，跳过签到循环")
            return
        led = areg.RegLedger(reg)
        interval = float(cfg["checkin"].get("check_interval_seconds", 1800))
        while True:
            try:
                acts = await ck.run_cycle(reg, cfg, root, notices, led)
                done = [a for a in acts if a.get("result")]
                if done:
                    log.info("checkin 本轮: %s", [(a["site"], a["result"]) for a in done])
            except Exception as e:  # noqa: BLE001
                log.warning("checkin cycle failed: %s", e)
            await asyncio.sleep(interval)

    async def modelprobe_loop():
        """**主动模型测试（用户 2026-10-08，从 cron 移到框架）**：每小时对每站可用模型跑 chat 实测。

        不通过 → 站点级禁止该模型路由（`model_disabled`）；已禁模型测试成功 → 自动恢复。
        """
        from tap import modelprobe as mp
        pc = cfg.get("model_probe") or {}
        if not pc.get("enabled", True):
            log.info("model_probe 未启用，跳过主动测试循环")
            return
        interval = float(pc.get("interval_seconds", 3600))
        await asyncio.sleep(float(pc.get("startup_delay_seconds", 120)))
        while True:
            # ★ 2026-10-12 用户定案：**一轮完整跑完才排下一轮**（不做预算压缩、不并发两轮）。
            t0 = time.monotonic()
            log.info("modelprobe 本轮开始（无时间上限；完成后间隔 %ds 再排下一轮）", int(interval))
            try:
                acts = await mp.run_cycle(reg, cfg, notices)
                dur = (time.monotonic() - t0) / 60.0
                if acts:
                    log.info("modelprobe 本轮完成：用时 %.1f 分钟，变更 %s；下一轮 %.0f 分钟后",
                             dur, [(a["site"], len(a["disabled"]), len(a["restored"])) for a in acts],
                             interval / 60.0)
                else:
                    log.info("modelprobe 本轮完成：用时 %.1f 分钟，无变更；下一轮 %.0f 分钟后",
                             dur, interval / 60.0)
            except Exception as e:  # noqa: BLE001
                log.warning("modelprobe cycle failed after %.1f min: %s",
                            (time.monotonic() - t0) / 60.0, e)
            await asyncio.sleep(interval)

    async def trace_loop():
        """家族检查（ModelTrace 全量归因）：独立 24h 节奏，与 1h 健康检查分开。

        由 model_probe.trace_enabled 开关控制（默认 false）；单题硬上限见 trace.deadline_seconds。
        """
        from tap import modelprobe as mp
        pc = cfg.get("model_probe") or {}
        if not pc.get("trace_enabled", False):
            log.info("家族检查未启用（model_probe.trace_enabled=false），跳过")
            return
        tick = float(pc.get("trace_tick_seconds", 900))   # ★ 每 tick 醒一次，只跑到期目标
        await asyncio.sleep(float(pc.get("trace_startup_delay_seconds", 600)))
        while True:
            t0 = time.monotonic()
            try:
                stats = await mp.trace_all(reg, cfg)
                log.info("家族检查本轮完成：用时 %.1f 分钟，%s", (time.monotonic() - t0) / 60,
                         {k: v for k, v in stats.items() if k != "identities"})
            except Exception as e:  # noqa: BLE001
                log.warning("家族检查本轮失败 after %.1f min: %s", (time.monotonic() - t0) / 60, e)
            await asyncio.sleep(tick)

    async def authority_loop():
        """**权威模型列表自动刷新（用户 2026-10-08 要求「自动拉」）**。

        每 `model_value.authority_refresh_hours`（默认 168h=7 天）从 OpenRouter 重拉一次
        （经 resin；不是目标站点，但保持项目零直连）。每小时醒一次看新鲜度，陈旧才联网 → 成本≈0。
        `tap/modelmeta.py` 落盘后会自动失效 `modelvalue` 的缓存。
        """
        from tap import modelmeta
        mv = cfg.get("model_value") or {}
        if not mv.get("enabled", True):
            log.info("model_value 未启用，跳过权威列表刷新循环")
            return
        hours = modelmeta.refresh_hours(cfg)
        log.info("权威列表自动刷新：新鲜度阈值 %.0fh（当前 %.1fh）", hours, modelmeta.age_hours())
        while True:
            try:
                if modelmeta.is_stale(cfg):
                    n = await asyncio.to_thread(modelmeta.fetch, cfg)
                    log.info("权威列表已刷新：%d 条（OpenRouter，经 resin）", n)
                    tm = time.time()
                    with open(ROOT / "state" / "authority_refreshed_at", "w") as f:
                        f.write("%s\n" % tm)
                else:
                    log.info("权威列表仍新鲜（%.1fh / %.0fh），跳过", modelmeta.age_hours(), hours)
                await asyncio.sleep(3600)
                continue
            except Exception as e:  # noqa: BLE001
                log.warning("权威列表刷新失败（10 分钟后重试）：%s", e)
            await asyncio.sleep(600)

    async def judge_discover_loop():
        """裁判模型自动发现：定期用本地 gateway 试候选模型，选出能判分的 (model, host)。

        ★ 2026-12-29：cross_site 互审的裁判站会挂/429/不按格式回 → 不再写死 pairs；
          本循环自测全部候选（/v1/models 的 id×providers），结果落 state/judge_pairs.json。
        """
        from tap import judgediscover as jd
        ta = cfg.get("tool_audit") or {}
        if not ta.get("enabled", True) or not ta.get("judge", True):
            log.info("tool_audit 未启用，跳过裁判自动发现")
            return
        cs = ta.get("cross_site") or {}
        dcfg = cs.get("discover") or {}
        if not dcfg.get("enabled", True):
            log.info("judge discover 未启用，跳过裁判自动发现")
            return
        interval = float(dcfg.get("interval_seconds", 21600))
        await asyncio.sleep(20)     # 等 gateway 端口起来再测（否则 All connection attempts failed）
        while True:
            try:
                res = await jd.discover(cfg, gw.judge.token,
                                        limit=int(dcfg.get("limit", 4)),
                                        max_candidates=int(dcfg.get("max_candidates", 48)),
                                        concurrency=int(dcfg.get("concurrency", 6)),
                                        timeout=float(dcfg.get("timeout_seconds", 30)))
                if res.get("pairs"):
                    gw.judge.pairs = [(p["model"], p["host"]) for p in res["pairs"]]
                    gw.judge.pairs_updated = int(time.time())
                    jd.save(res)
                    log.info("裁判自动发现：选出 %d 个裁判 %s", len(res["pairs"]),
                             [(p["model"], p["host"]) for p in res["pairs"]])
                    await asyncio.sleep(interval)
                    continue
                log.warning("裁判自动发现：本轮无可用候选（候选 %s 个），30 分钟后重试", res.get("tested"))
                await asyncio.sleep(1800)
                continue
            except Exception as e:  # noqa: BLE001
                log.warning("裁判自动发现失败（10 分钟后重试）: %s", e)
            await asyncio.sleep(600)

    async def on_startup(app_):
        sessions.start()
        app_["prune"] = asyncio.create_task(prune_loop())
        app_["autoreg"] = asyncio.create_task(autoreg_loop())
        app_["checkin"] = asyncio.create_task(checkin_loop())
        app_["modelprobe"] = asyncio.create_task(modelprobe_loop())
        app_["trace"] = asyncio.create_task(trace_loop())
        app_["authority"] = asyncio.create_task(authority_loop())
        app_["judge_discover"] = asyncio.create_task(judge_discover_loop())
        log.info("started on http://%s:%s%s  (token in state/client_token.txt)",
                 host, port, ("  +内网 " + ",".join(extra_hosts)) if extra_hosts else "")

    async def on_cleanup(app_):
        for k in ("prune", "autoreg", "checkin", "modelprobe", "trace", "authority", "judge_discover"):
            t = app_.get(k)
            if t:
                t.cancel()
        await sessions.stop()
        await jev.stop()

    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)

    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, host, port)
    await site.start()
    log.info("listening %s:%s", host, port)

    async def bind_extra(h: str, p: int) -> None:
        """给内网地址加一个监听 socket（同一 app / 同一 token），失败不影响主监听。"""
        delay, i = 5.0, 0
        while True:
            try:
                s = web.TCPSite(runner, h, p)
                await s.start()
                log.info("内网额外监听就绪 %s:%d（第 %d 次尝试）", h, p, i + 1)
                return
            except OSError as e:
                i += 1
                log.warning("内网绑定 %s:%d 失败（第 %d 次，%s）→ %.0fs 后重试", h, p, i, e, delay)
                await asyncio.sleep(delay)
                delay = min(delay * 2, 60.0)

    extra_binds = [asyncio.create_task(bind_extra(h, port)) for h in extra_hosts]

    stop = asyncio.Event()

    def _sig(*_):
        stop.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            asyncio.get_running_loop().add_signal_handler(sig, _sig)
        except NotImplementedError:
            pass
    await stop.wait()
    log.info("shutting down")
    for t in extra_binds:
        t.cancel()
    await runner.cleanup()
    return 0


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(description="token自动补充协议 框架")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--force", action="store_true", help="跳过 executor 环境守卫（仅调试用）")
    args = ap.parse_args()
    try:
        return asyncio.run(amain(args))
    except SystemExit as e:
        return int(e.code or 0)


if __name__ == "__main__":
    raise SystemExit(main())

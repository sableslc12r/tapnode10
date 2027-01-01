"""给其他 agent 的自动化工作流 API + 观测端点。

契约见 docs/agent-workflows.md。所有写操作**幂等**（同 host/account 二次提交只更新）。
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
from pathlib import Path

from aiohttp import web

log = logging.getLogger("tap.admin")


def _err(msg: str, status: int = 400, code: str = "bad_request"):
    return web.json_response({"ok": False, "error": msg, "code": code}, status=status)


def register(app: web.Application, *, cfg, reg, audit, sessions, jev, notices, gw, started_at: float,
             notebooks_root=None) -> None:
    notebooks_root = notebooks_root or Path(__file__).resolve().parent.parent
    def auth(fn):
        async def wrapper(request: web.Request):
            if not gw.auth_ok(request):
                raise web.HTTPUnauthorized(text=json.dumps({"ok": False, "error": "unauthorized"}),
                                           content_type="application/json")
            return await fn(request)
        return wrapper

    # ------------------------------------------------ 观测
    @auth
    async def healthz(request: web.Request):
        return web.json_response({
            "ok": True, "service": "token自动补充协议", "version": "0.1.0",
            "uptime_s": round(time.time() - started_at, 1),
            "sites": len(reg.list_sites()),
            "credentials": len(reg.all_credentials()),
            "banned": [h for h, b in reg.banned_hosts().items() if b.get("active")],
            "egress": sessions.status(),
            # ★ 2026-10-25 用户要求：出口池必须可观测（可用数/健康数/目标容量/每成员明细）
            "pool": sessions.pool_status(),
        })

    @auth
    async def stats(request: web.Request):
        hc = cfg["health"]
        rows = []
        # 关键：按健康库里**实际出现过的** (协议,模型,站点) 聚合。
        # 不能用站点声明的 models 列表（通配 "*" 会查不到任何数据）。
        keys = reg.health_keys()
        sites = {s["host"]: s for s in reg.list_sites()}
        for proto, model, site in keys:
            rate, n = reg.health_rate(proto, model, site, hc["window_hours"], hc["default_rate"])
            rows.append({"site": site, "protocol": proto, "model": model,
                         "rate": round(rate, 4), "samples": n,
                         "banned": site in (reg.banned_hosts().get(site, {}) or {}) and
                                   bool(reg.banned_hosts()[site].get("active"))})
        return web.json_response({"ok": True, "window_hours": hc["window_hours"],
                                 "default_rate": hc["default_rate"],
                                 "min_rate_floor": hc.get("min_rate", 0.05),
                                 "health": rows,
                                 "sites_declared": {h: s["models"] for h, s in sites.items()},
                                 "bans": reg.banned_hosts()})

    @auth
    async def egress_state(request: web.Request):
        return web.json_response({"ok": True, "egress": sessions.status()})

    @auth
    async def pool_state(request: web.Request):
        """出口池详细视图：容量自适应状态 + 每个成员（实例/出口IP/已用次数/存活时长）。"""
        return web.json_response({"ok": True, "pool": sessions.pool_status()})

    @auth
    async def pool_refill_now(request: web.Request):
        """手动触发一轮池维护（测活→换坏的→按自适应目标补齐/裁剪）。"""
        result = await sessions.pool_refill()
        return web.json_response({"ok": True, "result": result, "pool": sessions.pool_status()})

    # ------------------------------------------------ 站点
    @auth
    async def add_site(request: web.Request):
        try:
            d = await request.json()
        except Exception:
            return _err("invalid json")
        if not d.get("host"):
            return _err("host required")
        host = d["host"]
        site = {
            "host": host,
            "base_url": d.get("base_url") or f"https://{host}",
            "home_url": d.get("home_url") or f"https://{host}/",
            "protocols": d.get("protocols") or {"chat": True},
            "endpoints": d.get("endpoints") or {"chat": "/v1/chat/completions"},
            "models": d.get("models") or ["*"],
            "auth_style": d.get("auth_style") or {"chat": "bearer", "responses": "bearer", "messages": "x-api-key"},
            "instance": d.get("instance") or "A",
            "notes": d.get("notes"),
            # ★ 2026-10-15：站点能力层（UA 覆盖 / 身份档案 / 请求体补丁）；不传 = 保持原值
            "caps": d.get("caps"),
        }
        reg.upsert_site(site)
        # 懒模式：不在管理动作里做主动探针；需要即时自检请调 POST /admin/probe
        return web.json_response({"ok": True, "site": reg.get_site(host)})

    @auth
    async def list_sites(request: web.Request):
        return web.json_response({"ok": True, "sites": reg.list_sites()})

    @auth
    async def show_site(request: web.Request):
        host = request.match_info["host"]
        site = reg.get_site(host)
        if not site:
            return _err("site not found", 404, "not_found")
        hc = cfg["health"]
        health = {}
        for proto, on in site["protocols"].items():
            if not on:
                continue
            for model in site["models"]:
                rate, n = reg.health_rate(proto, model, host, hc["window_hours"], hc["default_rate"])
                health[f"{proto}|{model}"] = {"rate": round(rate, 4), "samples": n}
        return web.json_response({"ok": True, "site": site,
                                  "credentials": reg.all_credentials().__class__(
                                      c for c in reg.all_credentials() if c["site"] == host) if False else
                                  [c for c in reg.all_credentials() if c["site"] == host],
                                  "health": health,
                                  "banned": reg.banned_hosts().get(host)})

    # ------------------------------------------------ 账号
    @auth
    async def add_account(request: web.Request):
        host = request.match_info["host"]
        if not reg.get_site(host):
            return _err("site not found: add the site first (POST /admin/sites)", 404, "site_not_found")
        try:
            d = await request.json()
        except Exception:
            return _err("invalid json")
        key_hex = d.get("key_hex")
        if not key_hex:
            raw = d.get("key") or d.get("api_key") or d.get("token")
            if not raw:
                return _err("provide key / api_key / token (plaintext) or key_hex")
            key_hex = "hex:" + raw.encode("utf-8").hex()
        elif not str(key_hex).startswith("hex:"):
            # 传的是裸 hex → 补前缀，保证落库形态统一
            key_hex = "hex:" + str(key_hex)
        # ⚠️ 2026-10-07 修复：旧 id = f"{host}:{key_hex[4:12]}" 只取 key 的**前 4 字节**，
        # 同站 key 前缀相同（如全是 `sk-rb-…`）→ id 冲突 → 第二个账号**静默覆盖第一个**
        #（表现为 add 返回同一个 id、账号数不增加）。改用 key_hex 的 sha256 前 10 位。
        cred_id = d.get("id") or f"{host}:{hashlib.sha256(key_hex.encode()).hexdigest()[:10]}"
        reg.add_credential({"id": cred_id, "site": host, "key_hex": key_hex,
                            "label": d.get("label"), "enabled": d.get("enabled", 1),
                            "added_by": d.get("added_by") or request.headers.get("X-Agent", "agent")})
        # 懒模式：首次真实请求时惰性绑定 session
        return web.json_response({"ok": True, "credential": {"id": cred_id, "site": host,
                                                             "label": d.get("label"),
                                                             "enabled": bool(d.get("enabled", 1))}})

    @auth
    async def probe_now(request: web.Request):
        """按需自检：对全部凭据做一次首页探针（懒模式下的显式体检入口）。"""
        await sessions.refresh_all()
        return web.json_response({"ok": True, "egress": sessions.status()})

    # ------------------------------------------------ 模型目录
    @auth
    async def models_v1(request: web.Request):
        """OpenAI 兼容的模型清单：只含「可用账号」聚合出的模型。"""
        from . import catalog as catalog_mod
        return web.json_response(catalog_mod.openai_list(
            reg, cfg["health"], None, (cfg.get("model_probe") or {}).get("trace")))

    @auth
    async def models_admin(request: web.Request):
        """按提供商分组的完整目录（协议支持、健康率、样本数、账号启用情况）。

        ★ 2026-10-15：**不过指纹门槛**（require_fp=False）。运维要看全量，
        否则分不清「某模型为什么不在客户端清单里」（未产出指纹 / 被禁 / 无启用号）。
        """
        from . import catalog as catalog_mod
        cat = catalog_mod.catalog(reg, cfg["health"], require_fp=False)
        cat["ok"] = True
        return web.json_response(cat)

    @auth
    async def accounts_view(request: web.Request):
        from . import autodisable as ad
        stats = {s["credential_id"]: s for s in reg.credential_stats(cfg["health"]["window_hours"])}
        disabled_ids = {d["id"] for d in reg.disabled_credentials()}
        # 列**全部**凭据（含刚注册、还没流量、样本=0 的）——早期只列有事件的，新号看不见
        rows = []
        for c in reg.all_credentials():
            st = stats.get(c["id"], {})
            rows.append({"credential_id": c["id"], "site": c["site"], "label": c.get("label"),
                         "enabled": not (c["id"] in disabled_ids),
                         "samples": st.get("samples", 0), "ok": st.get("ok", 0),
                         "rate": st.get("rate"), "span_hours": st.get("span_hours", 0.0)})
        return web.json_response({
            "ok": True,
            "window_hours": cfg["health"]["window_hours"],
            "auto_disable": cfg.get("auto_disable", {}),
            "count": len(rows),
            "credentials": rows,
            "disabled": reg.disabled_credentials(),
            "would_disable_now": ad.evaluate(reg, cfg["auto_disable"], notices, dry_run=True)
            if cfg.get("auto_disable", {}).get("enabled") else [],
            "would_ban_sites_now": ad.evaluate_sites(reg, cfg["auto_disable"], cfg["health"], notices, dry_run=True)
            if cfg.get("auto_disable", {}).get("enabled") else [],
        })

    @auth
    async def account_enable(request: web.Request):
        cid = request.match_info["id"]
        try:
            d = await request.json()
        except Exception:
            d = {}
        ok = reg.enable_credential(cid, True)
        return web.json_response({"ok": True, "credential_id": cid, "changed": ok,
                                  "by": d.get("by") or request.headers.get("X-Agent", "agent"),
                                  "reason": d.get("reason", "")})

    @auth
    async def account_disable(request: web.Request):
        cid = request.match_info["id"]
        try:
            d = await request.json()
        except Exception:
            d = {}
        ok = reg.enable_credential(cid, False)
        return web.json_response({"ok": True, "credential_id": cid, "changed": ok,
                                  "by": d.get("by") or request.headers.get("X-Agent", "agent"),
                                  "reason": d.get("reason", "")})

    @auth
    async def autodisable_run(request: web.Request):
        from . import autodisable as ad
        dry = (request.query.get("dry_run", "1") not in ("0", "false", "no"))
        acts = ad.evaluate(reg, cfg["auto_disable"], notices, dry_run=dry)
        return web.json_response({"ok": True, "dry_run": dry, "actions": acts})

    # ------------------------------------------------ 禁用 / 恢复
    @auth
    async def ban_site(request: web.Request):
        host = request.match_info["host"]
        try:
            d = await request.json()
        except Exception:
            d = {}
        cat = d.get("category") or "other"
        path = notices.post("site_banned_manual", f"站点被手动禁用：{host}",
                            site=host, body=d.get("reason") or "手动禁用",
                            evidence={"category": cat, "by": d.get("by", "agent"),
                                      "material": (d.get("material") or "")[:2000],
                                      "audit_id": d.get("audit_id")},
                            actions=[f"确认后恢复：`DELETE /admin/unban/{host}`（会清零该站注册阈值统计）"])
        reg.ban(host, cat, d.get("gibberish"), d.get("reason") or "手动禁用", path)
        return web.json_response({"ok": True, "host": host, "active": True, "notice": path})

    @auth
    async def unban_site(request: web.Request):
        host = request.match_info["host"]
        try:
            d = await request.json()
        except Exception:
            d = {}
        by = d.get("by") or request.headers.get("X-Agent", "agent")
        changed = reg.unban(host, by)
        path = notices.post("site_unbanned", f"站点恢复：{host}", severity="info", site=host,
                            body=f"由 `{by}` 显式恢复；该站点已回到路由与模型清单。",
                            evidence={"changed": changed, "reason": d.get("reason", ""),
                                      "reset_scope": f"site:{host}", "reset_note": "注册失败/不可用计数已清零"},
                            actions=["观察后续健康率；若再次被自动禁用，说明站点侧问题尚未解决"])
        return web.json_response({"ok": True, "host": host, "changed": changed, "notice": path,
                                  "counter_reset": True})

    @auth
    async def list_bans(request: web.Request):
        return web.json_response({"ok": True, "bans": reg.banned_hosts()})

    # ------------------------------------------------ 工具审核候选（2026-12-30：网关只记录，cron 判定）
    @auth
    async def tool_candidates_list(request: web.Request):
        from . import toolcand
        st = request.query.get("status") or None
        try:
            rows = toolcand.list_candidates(reg, status=st)
        except Exception as e:  # noqa: BLE001
            return _err("%s: %s" % (type(e).__name__, e), 500, "db_error")
        return web.json_response({"ok": True, "status": st or "all",
                                  "count": len(rows), "candidates": rows})

    @auth
    async def tool_candidate_decide(request: web.Request):
        """cron 对某个候选站做判定：action=ban（禁站+notify）/ dismiss（只标误判）。"""
        host = request.match_info["host"]
        try:
            d = await request.json()
        except Exception:  # noqa: BLE001
            d = {}
        action = (d.get("action") or "").lower()
        by = d.get("by") or request.headers.get("X-Agent", "maintainer-cron")
        reason = d.get("reason") or ""
        from . import toolcand
        cand = toolcand.get(reg, host)
        if cand is None:
            return _err("候选不存在：%s（先看 GET /admin/tool_candidates）" % host, 404, "not_found")
        if action == "ban":
            path = notices.post("site_banned_tool",
                                f"站点被禁用（审核候选 · {by} 判定）：{host}",
                                severity="error", site=host,
                                body=reason or "工具审核候选：客户端未要求且执行了无关代码/命令",
                                evidence={"category": "tool_unsafe", "by": by, "reason": reason,
                                          "score": d.get("score"), "candidate": cand},
                                actions=[f"误禁可恢复：`DELETE /admin/unban/{host}`"],
                                refs=["GET /admin/tool_candidates"])
            reg.ban(host, "tool_unsafe", d.get("score"), reason or "工具审核候选判定", path)
            toolcand.decide(reg, host, "banned", by, reason)
            log.warning("BANNED(tool-candidate) site=%s by=%s", host, by)
            return web.json_response({"ok": True, "host": host, "status": "banned", "notice": path})
        if action == "dismiss":
            changed = toolcand.decide(reg, host, "dismissed", by, reason)
            return web.json_response({"ok": True, "host": host, "status": "dismissed",
                                      "changed": changed})
        return _err("action 必须是 ban 或 dismiss", 400, "bad_request")

    # ------------------------------------------------ 通知（Agent 读） / 审计
    @auth
    async def notices_list(request: web.Request):
        return web.json_response({"ok": True, "index": notices.index_text(),
                                  "notices": notices.list(int(request.query.get("limit", 50)))})

    @auth
    async def notices_get(request: web.Request):
        txt = notices.get(request.match_info["name"])
        if txt is None:
            return _err("notice not found", 404, "not_found")
        return web.json_response({"ok": True, "name": request.match_info["name"], "content": txt})

    @auth
    async def checkin_view(request: web.Request):
        from . import checkin as ck
        from . import autoreg as areg
        led = areg.RegLedger(reg)
        rows = []
        for s in reg.list_sites():
            h = s["host"]
            rows.append({"site": h,
                         "has_checkin_script": (notebooks_root / "sites" / h / "checkin.py").exists(),
                         "last_checkin_ts": ck.last_checkin_ts(led, h),
                         "consecutive_failures": ck.consecutive_failures(led, h)})
        return web.json_response({"ok": True, "config": cfg.get("checkin", {}), "sites": rows})

    @auth
    async def checkin_run(request: web.Request):
        from . import checkin as ck
        from . import autoreg as areg
        dry = request.query.get("dry_run", "1") not in ("0", "false", "no")
        force = request.query.get("force", "0") in ("1", "true", "yes")
        only = request.query.get("site") or None
        if dry:
            return web.json_response({"ok": True, "dry_run": True,
                                      "note": "dry_run 只看会不会触发；要真跑请带 dry_run=0"})
        acts = await ck.run_cycle(reg, cfg, notebooks_root, notices, areg.RegLedger(reg),
                                  only_site=only, force=force)
        return web.json_response({"ok": True, "dry_run": False, "force": force, "actions": acts})

    @auth
    async def site_creds_view(request: web.Request):
        """站点登录凭据概览（按账号；只回邮箱，**不回密码**）。"""
        return web.json_response({"ok": True, "login_creds": reg.all_login_creds(),
                                  "count": len(reg.all_login_creds())})

    @auth
    async def autoreg_view(request: web.Request):
        from . import autoreg as areg
        led = areg.RegLedger(reg)
        sites = []
        for s in reg.list_sites():
            h = s["host"]
            sites.append({"site": h,
                          "has_register_script": (notebooks_root / "sites" / h / "register.py").exists(),
                          "credentials_enabled": len(reg.credentials_for(h)),
                          "credentials_disabled": sum(1 for d in reg.disabled_credentials() if d["site"] == h),
                          "counters": led.counters(h)})
        return web.json_response({"ok": True, "config": cfg.get("auto_register", {}),
                                  "sites": sites, "recent_events": led.recent(None, 20)})

    @auth
    async def trace_run(request: web.Request):
        """手动触发一次家族检查（ModelTrace 全量归因）。

        dry_run=1 → 同步返回计划（零额度）；否则后台跑（全量数小时），立刻返回 started。
        ★ 复用 modelprobe._TRACE_RUNNING：上一轮没结束就返回 skipped，**绝不重叠**。
        """
        q = request.rel_url.query
        site = q.get("site") or None
        dry = (q.get("dry_run", "0") or "0") in ("1", "true", "yes")
        limit = int(q.get("limit") or 0)
        force = (q.get("force", "0") or "0") in ("1", "true", "yes")
        from . import modelprobe as mp
        if dry:
            st = await mp.trace_all(reg, cfg, dry_run=True, only_site=site, limit_models=limit)
            return web.json_response({"ok": True, "dry_run": True,
                                      "plan": {k: v for k, v in st.items() if k != "identities"},
                                      "identities": st.get("identities", [])})
        if mp._TRACE_RUNNING["v"]:
            return web.json_response({"ok": True, "skipped": "previous_round_still_running"})

        async def _bg():
            try:
                st = await mp.trace_all(reg, cfg, dry_run=False, only_site=site,
                                        limit_models=limit, force=force)
                log.info("手动家族检查完成：%s", {k: v for k, v in st.items() if k != "identities"})
            except Exception as e:  # noqa: BLE001
                log.warning("手动家族检查失败: %s", e)

        asyncio.get_event_loop().create_task(_bg())
        return web.json_response({"ok": True, "started": True, "site": site, "limit": limit})

    @auth
    async def autoreg_run(request: web.Request):
        from . import autoreg as areg
        dry = request.query.get("dry_run", "1") not in ("0", "false", "no")
        force = request.query.get("force", "0") in ("1", "true", "yes")
        only = request.query.get("site") or None
        led = areg.RegLedger(reg)
        acts = await areg.run_cycle(reg, cfg, notebooks_root, notices, cfg["health"], led,
                                    only_site=only, dry_run=dry, force=force)
        return web.json_response({"ok": True, "dry_run": dry, "force": force, "actions": acts})

    @auth
    async def audit_recent(request: web.Request):
        limit = int(request.query.get("limit", 20))
        return web.json_response({"ok": True, "rows": audit.recent(limit)})

    @auth
    async def audit_get(request: web.Request):
        row = audit.get(int(request.match_info["id"]))
        if not row:
            return _err("not found", 404, "not_found")
        return web.json_response({"ok": True, "row": row})

    # ------------------------------------------------ 裁判（跨站互审）自动发现
    @auth
    async def judge_view(request: web.Request):
        j = gw.judge
        last = {}
        try:
            pf = getattr(j, "_pairs_override_file", None)
            if pf and Path(str(pf)).exists():
                last = json.loads(Path(str(pf)).read_text())
        except Exception:  # noqa: BLE001
            last = {}
        return web.json_response({
            "ok": True,
            "pairs": [{"model": m, "host": h} for m, h in getattr(j, "pairs", [])],
            "updated": getattr(j, "pairs_updated", 0),
            "last_discover": {"updated": last.get("updated"), "tested": last.get("tested"),
                              "pairs": last.get("pairs")},
        })

    @auth
    async def judge_discover(request: web.Request):
        from . import judgediscover as jd
        dcfg = (((cfg.get("tool_audit") or {}).get("cross_site") or {}).get("discover") or {})
        res = await jd.discover(cfg, gw.judge.token,
                                limit=int(dcfg.get("limit", 4)),
                                max_candidates=int(dcfg.get("max_candidates", 48)),
                                concurrency=int(dcfg.get("concurrency", 6)),
                                timeout=float(dcfg.get("timeout_seconds", 30)))
        if res.get("pairs"):
            gw.judge.pairs = [(p["model"], p["host"]) for p in res["pairs"]]
            gw.judge.pairs_updated = int(time.time())
            jd.save(res)
        return web.json_response({"ok": True, "pairs": res.get("pairs"),
                                  "tested": res.get("tested"), "scores": res.get("scores")})

    app.add_routes([
        web.get("/healthz", healthz),
        web.get("/admin/judge", judge_view),
        web.post("/admin/judge/discover", judge_discover),
        web.get("/stats", stats),
        web.get("/admin/egress", egress_state),
        web.get("/admin/pool", pool_state),
        web.post("/admin/pool/refill", pool_refill_now),
        web.post("/admin/probe", probe_now),
        web.get("/v1/models", models_v1),
        web.get("/admin/models", models_admin),
        web.get("/admin/accounts", accounts_view),
        web.post("/admin/accounts/{id}/enable", account_enable),
        web.post("/admin/accounts/{id}/disable", account_disable),
        web.post("/admin/autodisable/run", autodisable_run),
        web.post("/admin/sites", add_site),
        web.get("/admin/sites", list_sites),
        web.get("/admin/sites/{host}", show_site),
        web.post("/admin/sites/{host}/accounts", add_account),
        web.post("/admin/ban/{host}", ban_site),
        web.delete("/admin/unban/{host}", unban_site),
        web.get("/admin/bans", list_bans),
        web.get("/admin/tool_candidates", tool_candidates_list),
        web.post("/admin/tool_candidates/{host}/decide", tool_candidate_decide),
        web.get("/admin/notices", notices_list),
        web.get("/admin/notices/{name}", notices_get),
        web.get("/admin/site-creds", site_creds_view),
        web.get("/admin/autoreg", autoreg_view),
        web.post("/admin/autoreg/run", autoreg_run),
        web.post("/admin/trace/run", trace_run),
        web.get("/admin/checkin", checkin_view),
        web.post("/admin/checkin/run", checkin_run),
        web.get("/admin/audit", audit_recent),
        web.get("/admin/audit/{id}", audit_get),
    ])

"""账号自动禁用：**连续 24h 成功率 < 10% 就自动禁用该账号（凭据）**。

用户判据（2026-10-07）：「如果一个账号成功率连续小于 10% 超过 24h，那么他会被自动禁用」。

实现：
  - 取窗口内每个凭据的 (samples, ok, first_ts, last_ts)（**已剔除恢复点之前的数据**）
  - 条件全部满足才禁用：
      ① 事件时间跨度 span_hours >= window_hours（说明「持续」了整整一个窗口）
      ② samples >= min_samples（样本太少不动手）
      ③ rate < threshold（默认 10%）
  - 禁用 = `credentials.enabled=0` → 该账号不再被路由 / 不再贡献模型
  - 同时在**通知**（notes/notices/）写一条给 Agent 的记录（笔记本已合并进通知）
  - **可显式恢复**：`POST /admin/accounts/{id}/enable` —— 会**自动写重置点清零该账号统计**，
    避免恢复后被同一批历史数据立刻再禁。

注意：禁用是「账号级」，而健康率存储键是 (协议,模型,站点)；这里按 credential_id 聚合，
所以同一账号在所有三元组上的表现都会计入。
"""
from __future__ import annotations

import logging
import time

log = logging.getLogger("tap.autodisable")


def evaluate(reg, cfg: dict, notices, dry_run: bool = False) -> list[dict]:
    """**账号级（凭据级）禁用 —— 用户 2026-10-07 定案；2026-10-08 收窄窗口**：

      取该账号**最近 `stats_window_hours`(默认 1 小时)**内的事件：
        ① **事件跨满 `span_hours`（默认 1 小时）**（持续观测了整小时）
        ② 这 1 小时内的**最大模型成功率仍 < `threshold`（默认 10%）**
           （等价于「所有有数据的模型都 <10%」；只要有一个模型 ≥10% 就不禁）
        另需样本合计 ≥ `min_samples`（默认 3），避免噪声。

    ⚠️ 窗口从 24h 缩到 1h 的意图：挡住「24h 里靠 1 个偶然成功的样本豁免整个账号」
    （例：某号整体 0%，但 24h 内恰有 1 次成功样本使 max(rate)=100%）——那些偶然样本
    往往落在 1 小时窗口之外，于是不再豁免。

    统计粒度仍是 (凭据, 协议, 模型)，且**剔除恢复点之前的数据**（恢复即清零）。
    """
    window = float(cfg.get("stats_window_hours", 1))     # 1h：算成功率（2026-10-08 定案）
    span_win = float(cfg.get("span_lookback_hours", 2))  # 2h：判「事件跨满 1h」（必须 > span_hours）
    span_req = float(cfg.get("span_hours", 1)) * 3600
    # ⚠️ 必须分两个窗口：若「统计窗口」和「跨度要求」都取 1h，跨度永远 <1h（窗口内最早事件最多 1h 前）
    #    → 判据永不成立。所以用 span_win(2h) 看事件跨度，用 window(1h) 算成功率。
    rows_rate = reg.credential_triple_stats(window)
    rows_span = reg.credential_triple_stats(span_win)
    span_by: dict[str, list[dict]] = {}
    for r in rows_span:
        span_by.setdefault(r["credential_id"], []).append(r)
    by_cred: dict[str, list[dict]] = {}
    for r in rows_rate:
        by_cred.setdefault(r["credential_id"], []).append(r)
    actions: list[dict] = []
    # 已禁用账号不再重复处理：否则每轮（600s）都会重新禁用一次并重复写通知（通知刷屏）。
    already_disabled = {c["id"] for c in reg.disabled_credentials()}
    for cred_id, rs in by_cred.items():
        if cred_id in already_disabled:
            continue
        total = sum(r["samples"] for r in rs)          # 1h 窗口内的样本
        if total < int(cfg["min_samples"]):
            continue
        # ★ 2026-11-03（r626）：账号级禁用必须有「≥ min_distinct_models 个不同模型」的证据。
        #   实测 kilo.ai（单凭据 keyless 站）13:01Z / 15:22Z 两次被禁，证据都只有 **1 个模型**
        #   （inclusionai/ling-3.1-flash-1019）的三协议各 1 条 401；而同一时刻 fail-closed 严格探针
        #   实测该站 21 个模型里 10 个 200 ⇒ 单模型故障被放大成「整站唯一凭据被禁 → 12 条可见模型掉出」。
        #   死号（key 失效 / 额度耗尽）会同时在多个模型上 0%，照旧禁用。
        if len({r["model"] for r in rs}) < int(cfg.get("min_distinct_models", 2)):
            continue
        sr = span_by.get(cred_id) or rs                # ① 事件跨度用更长回看窗
        first = min(r["first_ts"] for r in sr)
        last = max(r["last_ts"] for r in sr)
        span = last - first
        if span < span_req:                            # ① 事件没跨满 1 小时
            continue
        if max(r["rate"] for r in rs) >= cfg["threshold"]:   # ② 1h 内最大模型成功率 ≥10% → 不禁
            continue
        site = rs[0]["site"]
        rec = {"credential_id": cred_id, "site": site, "samples": total,
               "span_hours": round(span / 3600, 2),
               "models": [{"protocol": r["protocol"], "model": r["model"],
                           "rate": round(r["rate"], 4), "samples": r["samples"]} for r in rs],
               "action": "disable"}
        if not dry_run:
            win_s = float(cfg.get("stats_window_hours", 1))
            reg.enable_credential(cred_id, False, by="autodisable",
                                  reason=f"{win_s:.0f}h 内最大模型成功率 <{cfg['threshold']:.0%}（事件跨 {span/3600:.1f}h）")
            path = notices.post(
                "account_auto_disabled",
                f"账号被自动禁用：{cred_id}（{site}）",
                site=site,
                body=(f"该账号在**最近 {win_s:.0f} 小时**内的**最大模型成功率 {max(r['rate'] for r in rs):.0%}** "
                      f"< {cfg['threshold']:.0%}（事件跨 {span/3600:.1f}h；1h 窗口内样本 {total}，共 {len(rs)} 个模型）"
                      "→ 已 `enabled=0`，不再被路由、其模型也从清单消失。"),
                evidence={"credential_id": cred_id, "site": site, "span_hours": round(span / 3600, 2),
                          "threshold": cfg["threshold"], "stats_window_hours": win_s,
                          "span_required_hours": cfg.get("span_hours", 1),
                          "max_rate": round(max(r["rate"] for r in rs), 4),
                          "models": rec["models"]},
                actions=[
                    "逐个看 models：是整账号的 key 失效了，还是这批模型恰好都不可用",
                    f"修复后恢复：`POST /admin/accounts/{cred_id}/enable`（**会自动清零该账号阈值统计**）",
                    "若同站多个账号都被禁 → 更可能是站点侧问题，按站点处理",
                ])
            rec["notice"] = path
        actions.append(rec)
    return actions


def evaluate_sites(reg, cfg: dict, health_cfg: dict, notices, dry_run: bool = False) -> list[dict]:
    """**站级禁用 —— 用户 2026-10-07 定案（凭据级三元组版）**：

      站内**所有 (账号 × 模型) 三元组**在 24h 内的健康度 **最大值 ≤ 阈值（默认 10%）**
      （即：只要有任意一个账号在任意一个模型上 >10%，就不禁站）
      **且 至少存在一个三元组的数据跨度 ≥ `site_ban_span_hours`（默认 1 小时）**
      （即：要有跨过至少一小时的观测证据，不能只凭一小簇瞬时失败就禁站）
      → 才禁用**整个站点**。

    - 最小样本：`site_ban_min_samples`（默认 1，即"有数据"即可）；有数据的三元组数 < `site_ban_min_triples` → 不动手
    - 注册失败 / 新号从未调用成功 **都不算**禁站理由（用户明确）
    - 恢复：`DELETE /admin/unban/{host}`（会清零该站统计）
    """
    floor = float(health_cfg.get("min_route_rate", 0.10))
    win = float(health_cfg["window_hours"])
    min_n = int(health_cfg.get("site_ban_min_samples", 1))
    min_triples = int(health_cfg.get("site_ban_min_triples", 1))
    span_req = float(health_cfg.get("site_ban_span_hours", 1)) * 3600
    banned = {h for h, b in reg.banned_hosts().items() if b.get("active")}
    rows = reg.credential_triple_stats(win)
    by_site: dict[str, list[dict]] = {}
    for r in rows:
        if r["samples"] >= min_n:
            by_site.setdefault(r["site"], []).append(r)
    actions: list[dict] = []
    for site in reg.list_sites():
        host = site["host"]
        if host in banned:
            continue
        rs = by_site.get(host) or []
        if len(rs) < min_triples:
            continue
        triples = [{"credential_id": r["credential_id"], "protocol": r["protocol"],
                    "model": r["model"], "rate": round(r["rate"], 4), "samples": r["samples"],
                    "span_hours": round(r["span_hours"], 2),
                    "first_ts": r["first_ts"], "last_ts": r["last_ts"]} for r in rs]
        worst = max(t["rate"] for t in triples)          # 站内 (账号×模型) 的最大健康度
        if worst > floor:                                # 有任何一个 >10% → 不禁站
            continue
        # ★ 2026-11-03（r-boom）跨度判据修正：**必须同时看站点整体观测跨度**。
        #   原实现只取「单个 (号×模型) 三元组的 last-first」。但账号级规则每 10 分钟就摘掉一个坏号，
        #   坏号在被摘之前往往只被探过**一次** → 每个三元组 span=0 → 站级跨度判据永不成立。
        #   实测 peai.su：24h 1880 个三元组、健康度全 0%、真实观测连续 24h，却因 span=0 一直禁不掉，
        #   于是每小时继续被全量探测（1880 次/天全失败）——「站点爆炸」不被止损的真正机制。
        site_span = (max(t["last_ts"] for t in triples) - min(t["first_ts"] for t in triples)) / 3600.0
        best_span = max(max(t["span_hours"] for t in triples), site_span)
        if best_span * 3600 < span_req:                  # 站点整体也没跨过 1 小时 → 不禁站
            continue
        rec = {"site": host, "action": "ban_site",
               "reason": f"站内所有 (账号×模型) 24h 健康度最大值 {worst:.1%} ≤ {floor:.0%}，"
                         f"且存在 {best_span:.1f}h 跨度的观测证据",
               "triples": triples, "threshold": floor, "max_rate": round(worst, 4),
               "best_span_hours": round(best_span, 2)}
        if not dry_run:
            reg.ban(host, "low_health_all_models", None, rec["reason"], "")
            notices.post("site_banned_low_health",
                         f"站点被自动禁用（站内账号×模型健康度最大值都 ≤{floor:.0%}）：{host}",
                         site=host,
                         body=(f"该站点 24h 内 **{len(triples)} 个 (账号×模型) 组合**的健康度最大值只有 "
                               f"**{worst:.1%}**（≤ {floor:.0%}），且已有 **{best_span:.1f} 小时**跨度的观测证据 "
                               f"→ 按规则禁用整站，已从路由与模型清单移除。"),
                         evidence={"site": host, "threshold": floor, "window_hours": win,
                                   "max_rate": round(worst, 4), "best_span_hours": round(best_span, 2),
                                   "triples": triples},
                         actions=[
                             "逐个看 triples：是站点整体挂了（key 失效/额度耗尽/改接口）还是只是这批模型不可用",
                             f"确认恢复后：`DELETE /admin/unban/{host}`（会清零该站统计，避免立刻被再禁）",
                             "若站点已废弃 → 直接删站点或停用其全部凭据",
                         ])
            log.warning("SITE BANNED(low health) site=%s max_rate=%.3f triples=%s", host, worst, triples)
        actions.append(rec)
    return actions

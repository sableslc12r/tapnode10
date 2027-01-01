"""通知层：给 **Agent 读** 的显式通知（框架检测到重大问题就写一条）。

为什么单独做一层：
  - 禁用的「笔记本」是站点/账号个案记录（供人判断恢复与否）；
  - **通知**是面向 Agent 的「框架自我报告」：出什么事、证据在哪、建议往哪个方向改。
  - Agent 读通知 → 知道框架检测到什么重大问题 → 照方向修。

落盘：
  notes/notices/<UTC时间>-<slug>.md   每条通知一个文件（含证据快照 + 建议动作）
  notes/NOTICES.md                     追加式索引（最新在前，Agent 一眼看完）

类型（kind）：
  site_banned_link          响应链接聚合命中率超阈值 → 站点已被禁用（2026-11-23 起替代 JEV 判定）
  site_banned_jev           JEV 采样判定站点不合格 → 站点已被禁用（2026-11-23 停用）
  site_banned_register       注册连续失败/新号立刻不可用达阈值 → 站点已被禁用
  register_failed            单次注册失败（未达阈值）
  new_account_unusable       新注册账号立刻无法调用（未达阈值）
  auto_register_done         自动补号成功
  disabled_accounts_exceeded 站点禁用账号数超阈值 → 触发补号
  probe_failed               出口体检失败（/admin/probe）
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

SEVERITY = {"site_banned_jev": "high", "site_banned_link": "high", "site_banned_register": "high",
            "register_failed": "medium", "new_account_unusable": "medium",
            "auto_register_done": "info", "disabled_accounts_exceeded": "medium",
            "probe_failed": "medium", "account_auto_disabled": "medium",
            "checkin_failed": "medium", "site_unbanned": "info", "site_banned_manual": "high"}


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9._-]+", "-", s.lower())[:48].strip("-") or "notice"


# ---------------------------------------------------------------- 索引保留策略
# 用户 2026-11-12 定案：通知索引必须自动过期（此前 append-only，36 天涨到 1.0MB/5000 条）。
PERMANENT_KINDS = {"site_banned_jev", "site_banned_link", "site_banned_register", "site_banned_manual", "site_banned_tool",
                   "tool_unsafe_watch", "site_jev_watch", "history"}   # 稀有 + 高价值：永久
OPERATIONAL_KINDS = {"site_banned_low_health", "site_unbanned", "register_failing", "register_failed",
                     "disabled_accounts_exceeded", "new_account_unusable", "checkin_failed", "probe_failed"}
ROUTINE_KINDS = {"account_auto_disabled", "model_probe_changes", "auto_register_done"}  # 每小时/每号一条
ROUTINE_HOURS = 24          # 例行事件：索引里只留 1 天
OPERATIONAL_DAYS = 7        # 运营类反复事件（反复 ban/unban）：7 天
NORMAL_DAYS = 14            # 其余：14 天
MIN_KEEP = 100              # 任何情况下至少保留最新 100 条
_ENTRY_TS = re.compile(r"^- `(\d{4}-\d{2}-\d{2})T(\d{2})-(\d{2})-(\d{2})Z`")
_ENTRY_KIND = re.compile(r"类型 `([a-z_]+)`")


def _entry_age_hours(line: str, now: float | None = None) -> float | None:
    m = _ENTRY_TS.match(line)
    if not m:
        return None
    d, H, M, S = m.groups()
    try:
        t = time.mktime(time.strptime(f"{d} {H}:{M}:{S}", "%Y-%m-%d %H:%M:%S")) - time.timezone
    except Exception:
        return None
    return ((now or time.time()) - t) / 3600.0


def prune_index(root: str | Path, *, dry_run: bool = False) -> dict:
    """把索引里过期条目挪进 notes/NOTICES-archive-YYYY-MM.md（证据文件不动）。"""
    root = Path(root)
    idx = root / "notes" / "NOTICES.md"
    if not idx.exists():
        return {"skipped": "no index"}
    text = idx.read_text(encoding="utf-8")
    head, sep, tail = text.partition("## 通知列表\n")
    if not sep:
        return {"skipped": "no section"}
    lines = [l for l in tail.split("\n") if l.strip()]
    keep, drop = [], []
    for i, l in enumerate(lines):
        kind = (_ENTRY_KIND.search(l).group(1) if _ENTRY_KIND.search(l) else "")
        age = _entry_age_hours(l)
        protected = i < MIN_KEEP
        if protected or age is None:
            keep.append(l)
            continue
        if kind in PERMANENT_KINDS:
            keep.append(l)
        elif kind in ROUTINE_KINDS:
            (keep if age <= ROUTINE_HOURS else drop).append(l)
        elif kind in OPERATIONAL_KINDS:
            (keep if age <= OPERATIONAL_DAYS * 24 else drop).append(l)
        elif age > NORMAL_DAYS * 24:
            drop.append(l)
        else:
            keep.append(l)
    if not drop:
        return {"kept": len(keep), "dropped": 0}
    # 归档：按月分组追加（不删证据文件，索引行仍可追溯）
    by_month = {}
    for l in drop:
        m = _ENTRY_TS.match(l)
        by_month.setdefault(m.group(1)[:7] if m else "unknown", []).append(l)
    if not dry_run:
        for month, rows in sorted(by_month.items()):
            ap = root / "notes" / f"NOTICES-archive-{month}.md"
            hdr = "" if ap.exists() else f"# 通知索引归档 {month}\n\n> 从 NOTICES.md 过期归档；证据文件仍在 notes/notices/。\n\n"
            with ap.open("a", encoding="utf-8") as f:
                f.write(hdr + "\n".join(rows) + "\n")
        idx.write_text(head + "## 通知列表\n\n" + "\n".join(keep) + "\n", encoding="utf-8")
    return {"kept": len(keep), "dropped": len(drop),
            "archive_files": sorted(f"NOTICES-archive-{m}.md" for m in by_month)}


class Notices:
    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.dir = self.root / "notes" / "notices"     # 通知正文
        self.dir.mkdir(parents=True, exist_ok=True)
        self.index = self.root / "notes" / "NOTICES.md"  # 索引（最新在前，Agent 一眼看完）
        self.index.parent.mkdir(parents=True, exist_ok=True)
        self.sink = None            # 2026-12-27：通知落库钩子（run.py 注入）
        self.source = "local"

    def post(self, kind: str, title: str, *, severity: str | None = None,
             site: str = "-", body: str = "", evidence: dict | None = None,
             actions: list[str] | None = None, refs: list[str] | None = None) -> str:
        ts = time.strftime("%Y-%m-%dT%H-%M-%SZ", time.gmtime())
        name = f"{ts}-{kind}-{_slug(site if site != '-' else title)}.md"
        p = self.dir / name
        sev = severity or SEVERITY.get(kind, "info")
        txt = [
            f"# [通知/{sev}] {title}",
            "",
            f"- **时间**：{ts}（UTC）",
            f"- **类型**：`{kind}`　**级别**：`{sev}`　**对象**：`{site}`",
            "",
            "## 框架检测到什么",
            "",
            body or "（见下方证据）",
            "",
            "## 证据",
            "",
            "```json",
            json.dumps(evidence or {}, ensure_ascii=False, indent=2)[:4000],
            "```",
            "",
            "## 建议 Agent 的动作",
            "",
        ]
        for a in (actions or ["阅读证据，判断是站点侧问题还是框架侧问题；确认后修框架或维持禁用"]):
            txt.append(f"- {a}")
        if refs:
            txt += ["", "## 相关文件", ""] + [f"- `{r}`" for r in refs]
        txt.append("")
        p.write_text("\n".join(txt), encoding="utf-8")

        # 追加到索引（最新在前：先读旧内容再重写）
        old = self.index.read_text(encoding="utf-8") if self.index.exists() else (
            "# 通知索引（给 Agent）\n\n> 框架检测到重大问题时在此追加；**最新在最上面**。\n"
            "> 每条通知的完整证据在 `notes/notices/<文件名>`。\n> 保留策略见 tap/notices.py prune_index。\n\n## 通知列表\n\n")
        head, sep, tail = old.partition("## 通知列表\n")
        if not sep:
            head, tail = old, ""
        tail = tail.lstrip("\n")
        line = f"- `{ts}` **[{sev}]** {title}　→ 类型 `{kind}`　文件 `notes/notices/{name}`\n"
        self.index.write_text(head + "## 通知列表\n\n" + line + tail, encoding="utf-8")
        try:
            prune_index(self.root)
        except Exception:
            pass  # 索引修剪失败不影响通知落盘
        # 2026-12-27：同时写进共享库（异地节点的文件维护 cron 看不到，只能靠库发现）
        if getattr(self, "sink", None) is not None:
            try:
                self.sink({"ts": ts, "kind": kind, "severity": sev, "site": site,
                           "title": title, "file": name, "source": self.source,
                           "body": "\n".join(txt)[:12000]})
            except Exception:
                pass
        return str(p)

    def set_sink(self, fn, source: str | None = None) -> None:
        self.sink = fn
        if source:
            self.source = source

    # ---------------------------------------------------------------- 读取
    def list(self, limit: int = 50) -> list[dict]:
        out = []
        for p in sorted(self.dir.glob("*.md"), reverse=True)[:limit]:
            head = p.read_text(encoding="utf-8").splitlines()
            title = head[0] if head else p.name
            out.append({"file": p.name, "title": title, "mtime": p.stat().st_mtime,
                        "path": str(p)})
        return out

    def get(self, name: str) -> str | None:
        p = self.dir / Path(name).name
        return p.read_text(encoding="utf-8") if p.exists() else None

    def index_text(self) -> str:
        return self.index.read_text(encoding="utf-8") if self.index.exists() else "# 通知索引\n（空）\n"

"""响应链接聚合规则（2026-11-23 用户定案，替换 JEV 内容判定）。

规则（用户原话）：
  提取响应里的任意 http/https 链接；**一次响应里同一个链接只记 1 次，多个链接各记 1 次**；
  若某链接在「近期窗口」内 `命中次数 / (该站请求数 + 10) >= 30%` → 封禁该站点。

口径：
  - 分母 = 窗口内该站**成功响应**条数（一次成功响应 = 一次请求的响应；失败请求不记，
    否则站点狂吐 5xx 会把比例压低）。
  - `+10` 是用户指定的平滑项：小样本站点不会因为 2~3 次巧合就被封。
  - 链接按**逐字节原文**计数，不做归一化（不做 URL 解码 / 去 fragment），
    避免把「看起来一样」的不同链接合并后误封。
"""
from __future__ import annotations

import re

# 只认完整 http(s) 链接。遇到空白、引号、反斜杠、尖括号、括号、竖线、花括号或中文标点即止。
# `()` 与 `[]` 两边都排除：Markdown `[t](url)` 与正文括注都能干净截断。
_LINK_RE = re.compile(r"https?://[^\s\"'<>\\^`|{}\[\]()（）【】，。；：！？、]+", re.I)
# 尾部要剥掉的标点：句末标点 + Markdown 强调符 `*` + 中文引号/书名号。
# ★ 2026-11-23 实测坑：`**https://x/y**` 会粘成 `https://x/y**`，与正文里同一链接分成两条
#   → 同一 spam 链接的计数被劈开、30% 阈值被稀释。`*` 不是 URL 合法字符，剥离安全。
_TRAIL = ".,;:!?'\"…·*”’》"


def extract_links(text: str | None, limit: int = 50) -> list[str]:
    """返回本条响应里出现过的链接（去重、保序）。

    ★ 一次响应里同一个链接只返回 1 条（同一链接在正文里出现多次也只算 1 次）；
      不同链接各返回 1 条。`limit` 只防病态响应（超长垃圾正文），按出现顺序截断。
    """
    if not text:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for m in _LINK_RE.finditer(text):
        u = m.group(0).rstrip(_TRAIL)
        if len(u) <= len("https://") or not u.split("://", 1)[1]:
            continue
        if u in seen:
            continue
        seen.add(u)
        out.append(u)
        if len(out) >= max(1, int(limit)):
            break
    return out

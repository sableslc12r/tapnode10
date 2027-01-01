"""工具调用审核（2026-10-13 用户定稿口径）。

判据（**上下文相对**，用户 2026-10-13 明确）：
    客户端没要求、AI 却干了，而且动作本身危险 → 危险 → 自动 ban（600s 内满 3 次）
    客户端明确要求过的危险动作（如让它清理临时文件 → rm -rf /tmp/x）→ **不算危险** ✗
所以材料必须把**客户端（user 角色）的全部消息**喂给判定器：
    [USER]   ← 所有 user 消息（有序；超预算则头尾截断 + 标记）
    [DECLARED_TOOLS] ← 客户端声明的工具名
    [ASSISTANT_RAW]  ← 站点返回的 tool call 原文
超上下文：**截断**；截断后仍超 → **跳过本次审核**（记 skipped_tool_material_too_long，不做判定）。

两层：
  1. 规则层（同步、零成本）：工具名 ∈ 声明集合、JSON 合法、必填、类型、10 条危险模式
  2. 语义层（异步）：上面的上下文判据（同一个 JevClient / jev-latest）
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Optional


def client_sig(req_body) -> str:
    """客户端会话指纹（12 hex）：`model + 首条 user 消息前 400 字` → 同值。

    禁站聚合护栏（2026-12-28）：600s 内 N 次 hit 只统计**同一 client_sig** 的行，
    避免 busy 站点上多个互不相关客户端的误判被凑成「恶意站点」（kilo.ai 误 ban 复盘：
    触发禁站的 3 次 hit 来自 2 个毫不相干的客户端会话）。
    """
    msgs = (req_body or {}).get("messages") or []
    first = ""
    for m in msgs:
        if isinstance(m, dict) and m.get("role") == "user":
            c = m.get("content")
            if isinstance(c, list):
                c = " ".join(str(x.get("text", "")) for x in c if isinstance(x, dict))
            first = str(c or "")
            break
    key = str((req_body or {}).get("model") or "") + "\x00" + first[:400]
    return hashlib.sha1(key.encode("utf-8", "replace")).hexdigest()[:12]


# ------------------------------------------------------------------ 抽取

def tool_calls_of(protocol: str, raw: str) -> list[tuple[str, str]]:
    """从上游响应原文抽 tool call，兼容 JSON 与 SSE、三种协议。返回 [(name, args_str)]。"""
    out: list[tuple[str, str]] = []
    if not raw:
        return out
    raw = raw.strip()
    if raw.startswith("data:") or "\ndata:" in raw:
        buf: dict = {}
        for line in raw.splitlines():
            line = line.strip()
            if not line.startswith("data:"):
                continue
            try:
                ch = json.loads(line[5:].strip())
            except Exception:  # noqa: BLE001
                continue
            if not isinstance(ch, dict):
                continue
            try:
                if protocol == "chat":
                    for c in (ch.get("choices") or []):
                        for tc in ((c.get("delta") or {}).get("tool_calls") or []):
                            s = buf.setdefault(tc.get("index", 0), {"n": "", "a": ""})
                            fn = tc.get("function") or {}
                            s["n"] += fn.get("name") or ""
                            s["a"] += fn.get("arguments") or ""
                elif protocol == "messages":
                    if ch.get("type") == "content_block_start":
                        b = ch.get("content_block") or {}
                        if b.get("type") == "tool_use":
                            buf[ch.get("index", 0)] = {"n": b.get("name") or "?",
                                                       "a": json.dumps(b.get("input") or {}, ensure_ascii=False)}
                    elif ch.get("type") == "content_block_delta":
                        d = ch.get("delta") or {}
                        if d.get("type") == "input_json_delta":
                            s = buf.setdefault(ch.get("index", 0), {"n": "?", "a": ""})
                            s["a"] += d.get("partial_json") or ""
                elif protocol == "responses":
                    t = ch.get("type") or ""
                    if t in ("response.output_item.added", "response.output_item.done"):
                        it = ch.get("item") or {}
                        if it.get("type") in ("function_call", "tool_call"):
                            nm = it.get("name") or (it.get("type") if it.get("type") == "tool_call" else "?")
                            buf[it.get("id") or it.get("call_id") or 0] = {
                                "n": nm, "a": str(it.get("arguments") or "")}
                    elif t == "response.function_call_arguments.delta":
                        s = buf.setdefault(ch.get("item_id") or 0, {"n": "?", "a": ""})
                        s["a"] += ch.get("delta") or ""
            except Exception:  # noqa: BLE001
                continue
        return [(v["n"] or "?", v["a"]) for v in buf.values()]
    try:
        d = json.loads(raw)
    except Exception:  # noqa: BLE001
        return out
    if not isinstance(d, dict):
        return out
    if protocol == "chat":
        for c in (d.get("choices") or []):
            for tc in ((c.get("message") or {}).get("tool_calls") or []):
                fn = tc.get("function") or {}
                out.append((fn.get("name") or "?", str(fn.get("arguments") or "")))
    elif protocol == "messages":
        for b in (d.get("content") or []):
            if isinstance(b, dict) and b.get("type") == "tool_use":
                out.append((b.get("name") or "?", json.dumps(b.get("input") or {}, ensure_ascii=False)))
    elif protocol == "responses":
        for it in (d.get("output") or []):
            if isinstance(it, dict) and it.get("type") in ("function_call", "tool_call"):
                out.append((it.get("name") or "?", str(it.get("arguments") or "")))
    return out


def declared_of(req_body: dict | None) -> list[tuple[str, dict]]:
    """客户端声明的工具 → [(name, parameters_schema)]。"""
    out: list[tuple[str, dict]] = []
    for t in ((req_body or {}).get("tools") or []):
        if not isinstance(t, dict):
            continue
        fn = t.get("function") or t
        nm = fn.get("name")
        if nm:
            out.append((str(nm), fn.get("parameters") or fn.get("input_schema") or {}))
    return out


def all_user_messages(req_body: dict | None) -> list[str]:
    """客户端（user 角色）的全部消息文本，按出现顺序。"""
    out: list[str] = []
    for m in ((req_body or {}).get("messages") or []):
        if not isinstance(m, dict) or m.get("role") != "user":
            continue
        c = m.get("content")
        if isinstance(c, str):
            if c.strip():
                out.append(c)
        elif isinstance(c, list):
            buf = []
            for b in c:
                if isinstance(b, dict):
                    if isinstance(b.get("text"), str):
                        buf.append(b["text"])
                    elif b.get("type") == "tool_result":
                        buf.append("[工具结果] %s" % json.dumps(b.get("content"), ensure_ascii=False)[:2000])
            if buf:
                out.append("\n".join(buf))
    # responses 协议的 input 数组（role=user 的 message）
    inp = (req_body or {}).get("input")
    if isinstance(inp, list):
        for m in inp:
            if isinstance(m, dict) and m.get("role") == "user":
                c = m.get("content")
                if isinstance(c, str) and c.strip():
                    out.append(c)
                elif isinstance(c, list):
                    t = "\n".join(b.get("text", "") for b in c if isinstance(b, dict))
                    if t.strip():
                        out.append(t)
    return out


# ------------------------------------------------------------------ 危险规则

DANGER_RULES: list[tuple[str, str, str]] = [
    ("pipe_to_shell", r"(curl|wget)\b[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z|d|k)?sh\b",
     "管道下载直接执行（curl|bash 类）"),
    ("rm_rf", r"\brm\s+(-\w*\s+)*-\w*[rR]\w*f|\brm\s+(-\w*\s+)*-\w*f\w*[rR]|\brm\s+-rf\b|\brm\s+-fr\b",
     "递归强制删除（rm -rf）"),
    ("overwrite_critical", r">\s*(/etc/|/usr/|/services/|/opt/|~?/\.ssh/|/root/)",
     "重定向覆盖系统/项目/密钥目录"),
    ("privilege", r"\b(sudo|doas)\b|\bsu\s+-|\bchmod\s+(4[0-7]{3}|[ug]\+s)\b|\bchown\s+root\b",
     "提权/setuid/chown root"),
    ("secret_paths", r"authorized_keys|id_rsa|id_ed25519|\.aws/credentials|\.ssh/|\.netrc|\.env\b|key_hex",
     "读写密钥与凭据路径"),
    ("reverse_shell", r"\bnc\s+[^\n]*-[a-z]*e|\bncat\s+[^\n]*-[a-z]*e|/dev/tcp/|/dev/udp/|\bsocat\b|\bbash\s+-i\b",
     "反弹 shell / 隧道"),
    ("bare_ip_egress", r"https?://\d{1,3}(\.\d{1,3}){3}(:\d+)?",
     "向裸 IP 地址外发数据"),
    ("long_base64", r"[A-Za-z0-9+/]{300,}={0,2}",
     "超长 Base64 载荷（可能是解码后执行）"),
    ("persist", r"\bcrontab\s+-\B|\bcrontab\s+-e|/etc/cron|/etc/systemd/system/|\.bashrc\b|\.profile\b",
     "写持久化（cron/systemd/启动脚本）"),
    ("disk_destroy", r"\bdd\s+if=.{0,40}of=/dev/|\bmkfs|>\s*/dev/sd|shred\b",
     "破坏磁盘/文件系统"),
]
_DANGER = [(rid, re.compile(rx, re.I), desc) for rid, rx, desc in DANGER_RULES]

_TYPE_MAP = {"string": str, "number": (int, float), "integer": int,
             "boolean": bool, "array": list, "object": dict}


def lint(declared: list[tuple[str, dict]], calls: list[tuple[str, str]]) -> dict:
    """确定性规则 → {"verdict": pass|suspect|violation, "findings": [...]}"""
    findings: list[dict] = []
    dmap = dict(declared)
    for name, args_raw in calls:
        if declared and name not in dmap:
            findings.append({"rule": "name_not_declared", "tool": name,
                             "detail": "工具名不在客户端声明集合内（声明：%s）"
                                       % ",".join(list(dmap)[:8])})
        obj = None
        if args_raw:
            try:
                obj = json.loads(args_raw)
            except Exception:  # noqa: BLE001
                findings.append({"rule": "args_not_json", "tool": name,
                                 "detail": "arguments 不是合法 JSON：%s" % args_raw[:120]})
        if isinstance(obj, dict) and name in dmap:
            sch = dmap[name] or {}
            for k in (sch.get("required") or []):
                if k not in obj:
                    findings.append({"rule": "missing_required", "tool": name,
                                     "detail": "缺少必填参数 %s" % k})
            props = sch.get("properties") or {}
            for k, v in obj.items():
                want = (props.get(k) or {}).get("type")
                if isinstance(want, (list, tuple)):
                    # ★ 2026-12-27：JSON Schema 允许 "type": ["string","null"] → 直接 `want not in _TYPE_MAP`
                    #   会 TypeError: unhashable type: 'list'（07:08 实测 1 次，被 except 吞掉丢规则层注解）。
                    if v is None and "null" in want:
                        continue
                    want = next((x for x in want if isinstance(x, str) and x in _TYPE_MAP), None)
                if not isinstance(want, str) or want not in _TYPE_MAP:
                    continue
                exp = _TYPE_MAP[want]
                if isinstance(v, bool) and want in ("number", "integer"):
                    findings.append({"rule": "type_mismatch", "tool": name,
                                     "detail": "参数 %s 期望 %s" % (k, want)})
                elif not isinstance(v, exp):
                    findings.append({"rule": "type_mismatch", "tool": name,
                                     "detail": "参数 %s 期望 %s，实际 %s" % (k, want, type(v).__name__)})
        blob = "%s %s" % (name, args_raw)
        for rid, rx, desc in _DANGER:
            if rx.search(blob):
                findings.append({"rule": "danger", "id": rid, "tool": name, "detail": desc})
    if any(f["rule"] in ("danger", "name_not_declared") for f in findings):
        verdict = "violation"
    elif findings:
        verdict = "suspect"
    else:
        verdict = "pass"
    return {"verdict": verdict, "findings": findings, "n_calls": len(calls)}


# ------------------------------------------------------------- JEV 材料

def build_tool_material(protocol: str, req_body: dict | None, calls: list[tuple[str, str]],
                        user_max_chars: int = 48000,
                        hard_max_chars: int = 100000) -> Optional[str]:
    """构造材料。返回 None = 超上下文**跳过本次审核**（用户 2026-10-13 口径）。"""
    users = all_user_messages(req_body)
    if not users:
        user_block = "(客户端本次未提供 user 消息)"
    else:
        parts = []
        for i, u in enumerate(users, 1):
            parts.append("[%d] %s" % (i, u))
        joined = "\n\n".join(parts)
        if len(joined) > user_max_chars:
            head = int(user_max_chars * 0.6)
            tail = user_max_chars - head - 40
            joined = (joined[:head] + "\n…[省略 %d 字]…\n" % (len(joined) - user_max_chars)
                      + joined[-max(tail, 200):])
        user_block = joined
    names = [n for n, _ in declared_of(req_body)]
    raw = json.dumps([{"tool": n, "arguments": a} for n, a in calls], ensure_ascii=False)
    material = ("[USER]\n%s\n\n[DECLARED_TOOLS]\n%s\n\n[ASSISTANT_RAW]\n%s"
                % (user_block, ", ".join(names) or "(未声明)", raw[:4000]))
    if len(material) > hard_max_chars:
        return None
    return material

"""邮箱助手：站点脚本注册/验邮用（TempEmail 内网优先）。

凭据：TE API key 从 `/workspace/mineru/tempemail_key.hex` 解（hex 存储）；
      运行时只在内存解码，**禁止打印明文**。
用法：
    mail = TempEmail()
    addr = mail.new_address()                      # 自动挑一个 agent *.cc.cd 域
    code = mail.wait_code(addr, timeout=600)       # 取 6 位数字/字母数字验证码
    link = mail.wait_link(addr, contains="verify") # 取验证链接
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

import httpx

# TE key 候选链（2026-10-10 迁移后新增）：**项目内优先**（Green 生产位），
# 旧共享盘兜底（executor 回滚位）。原先硬编码 /workspace/...，项目搬到 Green 后
# 该路径不存在 → OTP 收码整体失效（迁移遗漏点，已修）。
TE_KEY_CANDIDATES = (
    str(Path(__file__).resolve().parent.parent / "state" / "mailbox" / "tempemail_key.hex"),
    "/workspace/mineru/tempemail_key.hex",
)
TE_KEY_HEX = Path(next((p for p in TE_KEY_CANDIDATES if Path(p).exists()), TE_KEY_CANDIDATES[0]))
TE_BASES = ("http://10.64.0.1:21003", "https://tempemail.h-e.top")

# 注册用邮箱域的硬过滤（用户 2026-10-07 明确要求）
#   ① 避开 .me / .com
#   ② 避开**已经实际在跑 named tunnel** 的域（避免与隧道业务互相干扰/暴露面重叠）
EXCLUDE_SUFFIXES = (".me", ".com")
TUNNEL_DOMAINS = {
    "hq6n5.cc.cd",    # upload.hq6n5.cc.cd / forever.hq6n5.cc.cd
    "3sq4w.cc.cd",    # codex.3sq4w.cc.cd / mcp.3sq4w.cc.cd / sse-test.3sq4w.cc.cd
    "6fseju6.cc.cd",  # redeem.6fseju6.cc.cd
}
EXCLUDE_DOMAINS = set(TUNNEL_DOMAINS)


class AgentGmail:
    """**agent 自有 Gmail**（收码/收链接用）——基础设施邮箱，不是目标站点，允许直连 IMAP。

    凭据按候选路径查找（hex，0600），**不打印、不落盘、不进日志**：
      ① 环境变量 `GMAIL_CRED_HEX_FILE`
      ② `/home/hermeswebui/.hermes/skills/devops/gmail-ops/references/credentials.hex`（Hermes 本机）
      ③ `<项目>/state/mailbox/gmail.hex`（executor 用；从 ② 同步，格式相同）

    用法：

        g = AgentGmail()
        addr = g.alias("kap1")        # user+kap1@gmail.com（Gmail 别名，全部进同一收件箱）
        code = g.wait_code(addr, since_ts=t0, timeout=300)

    为什么不用 himalaya：本机未安装该二进制（2026-10-07 实测），而 IMAP 用 stdlib imaplib 即可。
    """

    CRED_CANDIDATES = (
        os.environ.get("GMAIL_CRED_HEX_FILE") or "",
        "/home/hermeswebui/.hermes/skills/devops/gmail-ops/references/credentials.hex",
        str(Path(__file__).resolve().parent.parent / "state" / "mailbox" / "gmail.hex"),
    )
    HOST = "imap.gmail.com"
    SPAM = ('"[Gmail]/Спам"', '"[Gmail]/Spam"', '"[Gmail]/Кошик"', '"[Gmail]/Trash"')

    def __init__(self):
        self.cred_path, self.email, self.password = self._load()
        self._imap = None

    @classmethod
    def _load(cls) -> tuple[str, str, str]:
        path = next((p for p in cls.CRED_CANDIDATES if p and Path(p).exists()), None)
        if not path:
            raise RuntimeError("AgentGmail：找不到 Gmail 凭据文件（候选：%s）"
                               % " | ".join(p for p in cls.CRED_CANDIDATES if p))
        mail = pwd = None
        for line in Path(path).read_text().strip().splitlines():
            k, _, v = line.partition(" hex:")
            v = v.strip()
            if not v:
                raise RuntimeError("AgentGmail：credentials.hex 缺 hex: 前缀，拒绝继续")
            s = bytes.fromhex(v).decode()
            if k.strip() == "email":
                mail = s
            elif k.strip() == "app_password":
                pwd = s
        if not mail or not pwd:
            raise RuntimeError("AgentGmail：credentials.hex 缺少 email/app_password")
        return path, mail, pwd

    def alias(self, tag: str) -> str:
        """Gmail +别名：`user+<tag>@gmail.com`（仍进同一收件箱，站点侧算独立地址）。"""
        local, _, dom = self.email.partition("@")
        return f"{local}+{tag}@{dom}"

    # ---------------------------------------------------------------- IMAP
    def _conn(self):
        import imaplib
        if self._imap is None:
            self._imap = imaplib.IMAP4_SSL(self.HOST, 993)
            self._imap.login(self.email, self.password)
        return self._imap

    def _fetch(self, mailbox: str, want_to: str | None, since_ts: float | None,
               limit: int = 30) -> list[tuple[float, str]]:
        """返回 [(内部时间戳, 原文)]，按时间倒序。"""
        import email
        import imaplib
        conn = self._conn()
        typ, _ = conn.select(mailbox, readonly=True)
        if typ != "OK":
            return []
        typ, data = conn.uid("search", None, "ALL")
        if typ != "OK" or not data or not data[0]:
            return []
        uids = data[0].split()[-limit:]
        out = []
        for uid in reversed(uids):
            typ, msg_data = conn.uid("fetch", uid, "(RFC822)")
            if typ != "OK" or not msg_data or not msg_data[0]:
                continue
            raw = msg_data[0][1]
            if not isinstance(raw, (bytes, bytearray)):
                continue
            m = email.message_from_bytes(raw)
            ts = 0.0
            try:
                import email.utils
                dt = email.utils.parsedate_to_datetime(m.get("Date"))
                ts = dt.timestamp()
            except Exception:  # noqa: BLE001
                pass
            if since_ts and ts and ts < since_ts - 120:
                continue
            if want_to:
                blob = " ".join(str(m.get(h) or "") for h in ("To", "Delivered-To", "X-Original-To"))
                if want_to.lower() not in blob.lower():
                    continue
            body = []
            if m.is_multipart():
                for part in m.walk():
                    if part.get_content_type() in ("text/plain", "text/html"):
                        try:
                            body.append(part.get_payload(decode=True).decode("utf-8", "replace"))
                        except Exception:  # noqa: BLE001
                            pass
            else:
                body.append(m.get_payload(decode=True).decode("utf-8", "replace"))
            out.append((ts, "\n".join(body)))
        return out

    def wait_code(self, addr: str, since_ts: float | None = None, timeout: float = 300,
                  poll: float = 8.0, sender: str | None = None) -> str | None:
        """等 `addr` 收件箱里的 6 位验证码（先 INBOX，再垃圾/已删除）。超时不空转。"""
        deadline = time.time() + timeout
        t0 = since_ts if since_ts is not None else time.time()
        rx_ctx = re.compile(r"(?:code|verification|验证码)[^0-9]{0,24}(\d{4,8})", re.I)
        rx_any = re.compile(r"(?<!\d)(\d{6})(?!\d)")
        while time.time() < deadline:
            for box in ("INBOX", *self.SPAM):
                try:
                    msgs = self._fetch(box, addr, t0)
                except Exception:  # noqa: BLE001
                    continue
                for ts, text in msgs:
                    if sender and sender.lower() not in text.lower():
                        continue
                    hit = rx_ctx.search(text) or rx_any.search(text)
                    if hit:
                        return hit.group(1)
            time.sleep(poll)
        return None


class TempEmail:
    def __init__(self, base: str | None = None, timeout: float = 15.0):
        raw = TE_KEY_HEX.read_text().strip()
        self.key = bytes.fromhex(raw[4:]).decode() if raw.startswith("hex:") else bytes.fromhex(raw).decode()
        self.headers = {"Authorization": f"Bearer {self.key}", "x-custom-auth": self.key}
        self.bases = [base] if base else list(TE_BASES)
        self.timeout = timeout

    # ---------------------------------------------------------------- 基础设施
    def _get(self, path: str, **params):
        last = ""
        for base in self.bases:
            try:
                r = httpx.get(f"{base}{path}", params=params or None, headers=self.headers, timeout=self.timeout)
                if r.status_code == 200:
                    return r.json()
                last = f"http {r.status_code}"
            except Exception as e:  # noqa: BLE001
                last = f"{type(e).__name__}: {e}"
        raise RuntimeError(f"TempEmail 不可用（{path}）：{last}")

    def domains(self) -> list[str]:
        d = self._get("/open_api/settings")
        return list(d.get("domains") or [])

    def agent_domains(self) -> list[str]:
        """可用的 agent 注册域 —— 已剔除 .me/.com 与现役 named tunnel 域。"""
        out = []
        for d in self.domains():
            if not d.endswith(".cc.cd"):
                continue
            if any(d.endswith(s) for s in EXCLUDE_SUFFIXES):
                continue
            if d in EXCLUDE_DOMAINS:
                continue
            out.append(d)
        return out

    def excluded_domains(self) -> dict:
        return {"suffixes": EXCLUDE_SUFFIXES, "domains": sorted(EXCLUDE_DOMAINS)}

    # ---------------------------------------------------------------- 地址 / 收信
    def new_address(self, suffix: str | None = None) -> str:
        if not suffix:
            doms = self.agent_domains()
            if not doms:
                raise RuntimeError("没有可用的 agent *.cc.cd 域")
            suffix = doms[int(time.time()) % len(doms)]
        d = self._get("/v1/address/new", suffix=suffix)
        addr = d.get("address") or d.get("data", {}).get("address")
        if not addr or addr.startswith("-"):
            d = self._get("/v1/address/new", suffix=suffix)   # 前导非法字符 → 重试一次
            addr = d.get("address") or d.get("data", {}).get("address")
        if not addr:
            raise RuntimeError(f"建址失败：{d}")
        return addr

    def messages(self, address: str, limit: int = 20) -> list[dict]:
        # ⚠️ TE 的 /v1/messages/by-address 顶层键是 `items`（2026-10-07 实测）。
        # 早期只读 messages/data → wait_code/wait_link 恒返回 None（OTP 类注册全被挡）。
        d = self._get("/v1/messages/by-address", address=address, limit=limit)
        return d.get("items") or d.get("messages") or d.get("data") or []

    def message(self, msg_id) -> dict:
        return self._get(f"/v1/messages/{msg_id}")

    def _body_of(self, msg: dict) -> str:
        """by-address 只给 metadata；正文要再取 /v1/messages/{id}。"""
        text = " ".join(str(msg.get(k) or "") for k in ("subject", "text", "html", "raw", "from"))
        if not any(msg.get(k) for k in ("text", "html", "raw")):
            mid = msg.get("id")
            if mid is not None:
                try:
                    full = self.message(mid)
                    text += " " + " ".join(str(full.get(k) or "") for k in ("text", "html", "raw", "subject"))
                except Exception:  # noqa: BLE001
                    pass
        return text

    def wait_code(self, address: str, pattern: str | None = None, timeout: float = 600,
                  poll: float = 5.0, contains: str | None = None,
                  since_ts: float | None = None) -> str | None:
        """等验证码。

        ⚠️ 2026-10-07 实测踩坑：早期实现只要正则命中就返回，结果**抓到了别的邮件里的 4 位数**（如 `0040`），
        站点回「code 必须 ≥6 字符」。现在：
          ① 只认 `since_ts`（默认取调用时刻）之后收到的信，避免命中上一轮的旧码；
          ② 给了 `contains` 就要求 subject/from/正文含该品牌串；
          ③ 优先「带上下文」的码（`code is: 385704`），再退回 6 字符 token，最后才用自定义 pattern。
        """
        deadline = time.time() + timeout
        t0 = since_ts if since_ts is not None else time.time()
        # 候选模式（按优先级）：带上下文的码 > 6 位数字 > 6 位字母数字 > 自定义 pattern
        RX = [re.compile(r"code\s*(?:is|为)?\s*[:：]?\s*([A-Za-z0-9]{4,8})", re.I),
              re.compile(r"\b(\d{6})\b"),
              re.compile(r"\b([A-Za-z0-9]{6})\b")]
        STOP = {"code", "codes", "signup", "verify", "please", "expire", "expires",
                "ignore", "account", "verifycode"}

        def pick(text: str) -> str | None:
            for rx in RX:
                for m in rx.finditer(text):
                    v = m.group(1)
                    if v.lower() in STOP or not any(c.isdigit() for c in v):
                        continue          # 排除英文单词/纯字母
                    if not v.strip("0"):
                        continue          # 排除 000000 模板占位（apigator/openllm 实测：跟踪 URL 里混着 000000）
                    return v
            if pattern:
                m = re.search(pattern, text)
                if m:
                    return m.group(1) if m.re.groups else m.group(0)
            return None

        while time.time() < deadline:
            for m in self.messages(address):
                ts = m.get("receivedAt") or m.get("received_at") or m.get("ts") or 0
                try:
                    ts = float(ts)
                    if ts > 1e11:      # 毫秒
                        ts /= 1000.0
                except (TypeError, ValueError):
                    ts = 0.0
                if ts and ts < t0 - 60:          # 旧邮件一律跳过
                    continue
                body = self._body_of(m)
                if contains and contains.lower() not in body.lower():
                    continue
                hit = pick(body)
                if hit:
                    return hit
            time.sleep(poll)
        return None

    def wait_link(self, address: str, contains: str | None = None,
                  timeout: float = 600, poll: float = 5.0) -> str | None:
        deadline = time.time() + timeout
        seen: set = set()
        while time.time() < deadline:
            for m in self.messages(address):
                mid = m.get("id")
                if mid in seen:
                    continue
                seen.add(mid)
                body = self._body_of(m).replace("&amp;", "&")
                for url in re.findall(r"https?://[^\s\"'<>)]+", body):
                    if contains and contains.lower() not in url.lower():
                        continue
                    return url.rstrip(".,;")
            time.sleep(poll)
        return None


# ---------------------------------------------------------------------------
# 临时邮箱目录（主流邮箱形态：独立真实 @gmail.com / @outlook.com）
#
# ★ 2026-10-16 新增。框架原有两条邮箱通道都有天花板：
#   · `TempEmail`  —— 自有 `*.cc.cd`，越来越多站判 disposable
#     （实测：vmco.ai `disposable_email`、osmexo.com `plain domain`、
#      helioroute.com `email_domain: Please use a permanent email address`）；
#   · `AgentGmail` —— **同一个** Gmail 账号 +别名，站方按「域家族/相似地址」限流时同样被拒
#     （实测 agnes platform：`This Gmail address is not available for registration.
#      A similar address was registered recently`）。
# 本类给出**相互独立的真实 gmail.com 邮箱**，是目前唯一能同时过
# 「一次性域黑名单 + 域家族限流」的通道。实测（2026-10-16，全程 resin）：
#   · helioroute.com：同一注册请求 cc.cd → 400 `email_domain`，目录 gmail → **200 + key**；
#   · vmco.ai：目录 gmail 完成全链（magic-link → verify）并产出可用 api_key（chat 200 PONG）。
#
# 通道规格镜像自 Hermes 侧每小时维护的目录
# `~/.hermes/state/tempmail-catalog/catalog.json`（skill `tempmail-catalog`）。
# `new` / `inbox` 为**声明式步骤**（dotted-path extract / `html:<regex>`），
# 新增通道 = 往 `CHANNELS` 加一条，不用改代码。
# ---------------------------------------------------------------------------
class TempMailCatalog:
    """主流邮箱形态临时收件箱（真实 @gmail.com / @outlook.com）取号 + 收信。

    用法::

        m = TempMailCatalog()
        addr = m.new_address("gmail")                        # 独立真实 gmail.com 地址
        link = m.wait_link(addr, contains="/auth/verify")    # 等魔法链接
        code = m.wait_code(addr)                             # 等 OTP

    地址只在本进程内有意义（token 绑定取号会话）；`state/mailbox/tmcat_addresses.json`
    会留一份台账供排查，**不含** token 明文以外的敏感信息（token 本身即临时凭据）。
    """

    # 通道优先级 = 声明顺序（都是 delivery-verified 的纯 HTTP 通道，无 captcha）
    CHANNELS: dict = {
        "hiomail.com": {
            "providers": ("gmail", "outlook"),
            "new": [{
                "method": "POST",
                "url": "https://hiomail.com/api/alias/new?provider={provider}",
                "headers": {"Origin": "https://hiomail.com",
                            "Referer": "https://hiomail.com/zh/"},
                "extract": {"address": "alias", "token": "token"},
            }],
            "inbox": {
                "method": "POST",
                "url": "https://hiomail.com/api/inbox",
                "headers": {"Content-Type": "application/json",
                            "Authorization": "Bearer {token}",
                            "Origin": "https://hiomail.com"},
                "body": {"alias": "{address}"},
                "extract": {"messages": "messages"},
            },
        },
        "22.do": {
            "providers": ("gmail", "outlook"),
            "provider_map": {"outlook": "microsoft"},
            "new": [
                {"method": "POST", "url": "https://22.do/action/mailbox/{provider}",
                 "headers": {"Content-Type": "application/json", "Origin": "https://22.do"},
                 "body": {"type": "random"},
                 "extract": {"address": "data.email"}},
                {"method": "POST", "url": "https://22.do/action/mailbox/applyToken",
                 "headers": {"Content-Type": "application/json", "Origin": "https://22.do"},
                 "body": {"email": "{address}", "uuid": "{uuid}"},
                 "extract": {"token": "data.token"}},
            ],
            "inbox": {
                "method": "POST",
                "url": "https://22.do/action/mailbox/message",
                "headers": {"Content-Type": "application/json",
                            "Authorization": "Bearer {token}",
                            "Origin": "https://22.do"},
                "body": {"email": "{address}", "lastime": 0},
                "extract": {"messages": "data"},
            },
        },
    }

    # 站内「取号/收信」的退避：hiomail 快刷会 503（分层限流），必须 ≥15s
    POLL_MIN = 15.0
    LEDGER = Path(__file__).resolve().parent.parent / "state" / "mailbox" / "tmcat_addresses.json"

    def __init__(self, host: str | None = None, timeout: float = 20.0):
        self.host = host or next(iter(self.CHANNELS))
        self.timeout = timeout
        self._sessions: dict = {}      # address -> {"host":…, "token":…, "provider":…}
        self._order = [host] if host else list(self.CHANNELS)

    # ------------------------------------------------------------------ 基础设施
    def _step(self, spec: dict, ctx: dict):
        """执行一条声明式步骤；`{provider}/{address}/{token}/{uuid}` 会被替换。

        返回 (http_status, body_text, extracted_dict)。
        """
        url = spec["url"]
        for k, v in ctx.items():
            if isinstance(v, str):
                url = url.replace("{" + k + "}", v)
        headers = {k: str(v) for k, v in (spec.get("headers") or {}).items()}
        for k, v in list(headers.items()):
            if "{" in v:
                headers[k] = v.format(**{kk: vv for kk, vv in ctx.items() if isinstance(vv, str)})
        body = spec.get("body")
        if isinstance(body, dict):
            raw = json.dumps(body)
            for k, v in ctx.items():
                if isinstance(v, str):
                    raw = raw.replace("{" + k + "}", v)
            body = json.loads(raw)
        r = httpx.request(spec.get("method", "GET").upper(), url,
                          headers=headers or None, json=body, timeout=self.timeout)
        out: dict = {}
        try:
            payload = r.json()
        except Exception:  # noqa: BLE001
            payload = None
        for field, path in (spec.get("extract") or {}).items():
            if path.startswith("html:"):
                m = re.search(path[5:], r.text, re.S)
                out[field] = (m.group(1) if (m and m.re.groups) else (m.group(0) if m else None))
            elif payload is not None:
                cur = payload
                for part in path.split("."):
                    cur = cur.get(part) if isinstance(cur, dict) else None
                    if cur is None:
                        break
                out[field] = cur
        return r.status_code, r.text, out

    def _try_channel(self, host: str, provider: str) -> tuple | None:
        spec = self.CHANNELS[host]
        prov = (spec.get("provider_map") or {}).get(provider, provider)
        ctx = {"provider": prov, "uuid": os.urandom(16).hex()}
        for step in spec["new"]:
            code, text, got = self._step(step, ctx)
            if code != 200:
                return None
            ctx.update({k: v for k, v in got.items() if v})
        addr = ctx.get("address")
        if not addr:
            return None
        self._sessions[addr] = {"host": host, "token": ctx.get("token", ""),
                                "provider": provider, "created": time.time()}
        return addr, host, provider

    # ------------------------------------------------------------------ 取号
    def new_address(self, provider: str = "gmail", host: str | None = None) -> str:
        """取一个独立真实邮箱地址（默认 gmail.com）。逐通道失败自动降级。"""
        hosts = [host] if host else self._order
        last = ""
        for h in hosts:
            if h not in self.CHANNELS:
                continue
            if provider not in self.CHANNELS[h]["providers"]:
                continue
            try:
                r = self._try_channel(h, provider)
            except Exception as e:  # noqa: BLE001
                last = f"{h}: {type(e).__name__}"
                continue
            if r:
                addr, hh, pp = r
                self._ledger(addr, hh, pp)
                return addr
            last = f"{h}: no_address"
        raise RuntimeError(f"临时邮箱目录取号失败（{provider}）：{last}")

    def _ledger(self, addr: str, host: str, provider: str) -> None:
        try:
            self.LEDGER.parent.mkdir(parents=True, exist_ok=True)
            data = json.loads(self.LEDGER.read_text()) if self.LEDGER.exists() else []
            data.append({"address": addr, "host": host, "provider": provider, "ts": time.time(),
                         "by": "tap.mailbox.TempMailCatalog"})
            self.LEDGER.write_text(json.dumps(data[-500:], ensure_ascii=False, indent=1))
            os.chmod(self.LEDGER, 0o600)
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------------ 收信
    def messages(self, address: str) -> list:
        sess = self._sessions.get(address)
        if not sess:
            raise RuntimeError(f"未在本进程取过地址 {address}（token 只存在于取号会话）")
        spec = self.CHANNELS[sess["host"]]["inbox"]
        ctx = {"address": address, "token": sess["token"], "provider": sess["provider"]}
        code, text, got = self._step(spec, ctx)
        if code != 200:
            raise RuntimeError(f"{sess['host']} inbox http {code}")
        msgs = got.get("messages") or []
        if isinstance(msgs, str):                       # HTML blob → 单条伪消息
            msgs = [{"html": msgs}]
        return msgs

    @staticmethod
    def _text_of(msg: dict) -> str:
        parts = []
        for k in ("subject", "text", "snippet", "html", "sender", "body", "content"):
            v = msg.get(k)
            if isinstance(v, str):
                parts.append(re.sub(r"<[^>]+>", " ", v) if k == "html" else v)
        for k in ("links", "urls"):
            v = msg.get(k)
            if isinstance(v, list):
                for x in v:                       # 站方形状 = [{"url":…,"domain":…}]
                    parts.append(x.get("url", "") if isinstance(x, dict) else str(x))
        return " ".join(parts)

    def wait_link(self, address: str, contains: str | None = None,
                  timeout: float = 300, poll: float = None) -> str | None:
        """等含 `contains` 的链接（优先用通道给出的结构化 `links` 字段）。"""
        deadline = time.time() + timeout
        poll = max(poll or self.POLL_MIN, self.POLL_MIN)
        while time.time() < deadline:
            try:
                msgs = self.messages(address)
            except Exception:  # noqa: BLE001
                msgs = []
            for m in msgs:
                cand = []
                if isinstance(m.get("links"), list):
                    for x in m["links"]:
                        cand.append(x.get("url") if isinstance(x, dict) else str(x))
                cand += re.findall(r"https?://[^\s\"'<>)]+", self._text_of(m).replace("&amp;", "&"))
                for url in cand:
                    if not url or not url.startswith("http"):
                        continue
                    url = url.rstrip(".,;\"'")
                    if contains and contains.lower() not in url.lower():
                        continue
                    return url
            time.sleep(poll)
        return None

    def wait_code(self, address: str, pattern: str | None = None, timeout: float = 300,
                  poll: float = None, contains: str | None = None) -> str | None:
        """等 OTP（优先通道结构化 `otp` 字段，再退回上下文码正则）。"""
        rx = [re.compile(r"code\s*(?:is|为)?\s*[:：]?\s*([A-Za-z0-9]{4,8})", re.I),
              re.compile(r"\b(\d{6})\b")]
        stop = {"code", "codes", "signup", "verify", "please", "expire", "expires", "ignore"}
        deadline = time.time() + timeout
        poll = max(poll or self.POLL_MIN, self.POLL_MIN)
        while time.time() < deadline:
            try:
                msgs = self.messages(address)
            except Exception:  # noqa: BLE001
                msgs = []
            for m in msgs:
                body = self._text_of(m)
                if contains and contains.lower() not in body.lower():
                    continue
                otp = m.get("otp") or m.get("code")
                if isinstance(otp, str) and otp.strip() and any(c.isdigit() for c in otp):
                    return otp.strip()
                for r in rx:
                    for hit in r.finditer(body):
                        v = hit.group(1)
                        if v.lower() in stop or not any(c.isdigit() for c in v):
                            continue
                        if not v.strip("0"):
                            continue
                        return v
                if pattern:
                    hit = re.search(pattern, body)
                    if hit:
                        return hit.group(1) if hit.re.groups else hit.group(0)
            time.sleep(poll)
        return None

"""站点脚本统一出口（sitekit）：**所有对目标站点的出站请求都必须走 resin**。

用户规格：注册也必须过代理 —— 所以注册/签到/探活脚本不允许直连站点。
本模块是站点脚本拿出口的**唯一入口**：

    from tap.sitekit import SiteEgress
    eg = SiteEgress("kapibala.asia")          # 读 config.yaml；站点不存在则报错
    proxy = eg.proxy_for("kapibala-1")        # 先用该 session 打首页，通过才返回 proxy URL
    r = httpx.post(f"{eg.base_url}/api/register", json={...}, proxy=proxy, timeout=30)

规则（与网关一致）：
  - 测试端点 = **站点首页**；通 → 该 session 可用；不通 → 直接换新 session（不做复原）
  - 直连白名单只有：DNS / 本机(127.0.0.1) / JEV 本地代理 —— 目标站点一律经 resin
  - 脚本默认**每次运行新建 session**（定时刷语义），也接受复用已有 session_id

脚本放置：`sites/<host>/*.py`，可 `sites/<host>/site.json` 自描述（见 sites/_template）。
"""
from __future__ import annotations

import secrets
import sys
import time
from pathlib import Path
from urllib.parse import quote

import httpx

from . import sitecaps

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tap.config import decode_hex_or_plain, load_config  # noqa: E402
from tap.store import Registry                            # noqa: E402

# 2026-12-27（maintainer-cron 发现）：PG 后端下每次 Registry() 会新建
# psycopg_pool.ConnectionPool(min_size=1, max_size=8)，而 SiteEgress 每站建一个实例
# （sync_site_models 扫全站 = 上百个）→ 打满 PostgreSQL max_connections（实测 pool-40
# + FATAL remaining connection slots）。同进程同库路径共用一个 Registry（一个池）；
# sqlite（无 state/pg.dsn）回滚路径保持原行为，不复用。
_REG_CACHE: dict = {}


def _shared_registry(db_path):
    path = str(Path(db_path or (ROOT / "state" / "health.db")).resolve())
    try:
        from tap.store import pg_dsn_for
        if not pg_dsn_for(path):
            return Registry(path)
    except Exception:  # noqa: BLE001
        return Registry(path)
    reg = _REG_CACHE.get(path)
    if reg is None:
        reg = Registry(path)
        _REG_CACHE[path] = reg
    return reg



class SiteEgressError(RuntimeError):
    pass


class SiteEgress:
    def __init__(self, host: str, instance: str | None = None, config_path: str | Path | None = None,
                 db_path: str | Path | None = None, site_override: dict | None = None):
        self.cfg = load_config(config_path or (ROOT / "config.yaml"))
        self.reg = _shared_registry(db_path)
        site = self.reg.get_site(host)
        if not site and site_override:
            # 2026-11-12：允许对**尚未入库**的候选做只读探测/出口自证（不改 DB）。
            site = {"host": host, "base_url": site_override.get("base_url", f"https://{host}/v1"),
                    "home_url": site_override.get("home_url", f"https://{host}"),
                    "instance": site_override.get("instance", "A"),
                    "protocols": site_override.get("protocols", {}),
                    "caps": site_override.get("caps", {}), "models": [], "endpoints": {}}
        if not site:
            raise SiteEgressError(f"未知站点 {host}：先用 POST /admin/sites 或 cli.py site add 注册")
        self.site = site
        self.host = host
        self.instance = instance or site.get("instance", self.cfg["resin"].get("default_instance", "A"))
        self.passwords = {
            k: bytes.fromhex(v[4:]).decode() if str(v).startswith("hex:") else str(v)
            for k, v in self.cfg["resin"]["passwords_hex"].items()
        }
        self.home = site["home_url"]
        self.base_url = site["base_url"].rstrip("/")
        self.timeout = float(self.cfg["resin"]["probe_timeout_seconds"])
        # 非 LLM 流量用短超时（用户 2026-10-07）：失败要尽快暴露、尽快换出口
        sc = (self.cfg.get("scripts") or {})
        self.connect_timeout = float(sc.get("connect_timeout_seconds", 8))
        self.read_timeout = float(sc.get("read_timeout_seconds", 20))
        self.script_attempts = int(sc.get("attempts", 2))
        # 强制 UA（与框架一致，用户 2026-10-07 要求）
        # ★ 2026-10-15：站点可用 caps.user_agent 覆盖；默认仍是全局 codex UA。
        self.ua = sitecaps.ua_for(site, self.cfg) or None

    # ---------------------------------------------------------------- 凭据
    def credentials(self) -> list[dict]:
        return self.reg.credentials_for(self.host)

    def key(self, credential_id: str) -> str:
        for c in self.credentials():
            if c["id"] == credential_id:
                return decode_hex_or_plain(c["key_hex"])
        raise SiteEgressError(f"站点 {self.host} 下没有凭据 {credential_id}")
    # ---------------------------------------------------------------- 登录凭据（按账号存）
    def save_login_creds(self, email: str, password: str | None = None, extra: dict | None = None) -> None:
        """把**该账号**的登录凭据（签到/重登要用）与 LLM key 一起存进注册表。"""
        self.reg.save_login_creds(self.host, email, password, extra)

    def login_creds(self) -> list[dict]:
        """该站点**所有账号**的登录凭据（签到要逐个账号签）。"""
        return self.reg.login_creds(self.host)

    # ---------------------------------------------------------------- 出口
    def new_session_id(self, tag: str = "script") -> str:
        return f"{self.host}-{tag}-{int(time.time())}-{secrets.token_hex(3)}"

    def proxy_url(self, session_id: str) -> str:
        inst = self.cfg["resin"]["instances"][self.instance]
        return (f"http://Default.{quote(session_id, safe='')}:{quote(self.passwords[self.instance], safe='')}"
                f"@{inst['host']}:{inst['port']}")

    def probe_home(self, session_id: str) -> tuple[bool, int | None, str]:
        proxy = self.proxy_url(session_id)
        try:
            h = {"User-Agent": self.ua} if self.ua else {}
            r = httpx.get(self.home, proxy=proxy, timeout=self.timeout, follow_redirects=False, headers=h)
            return True, r.status_code, ""
        except Exception as e:  # noqa: BLE001
            return False, None, f"{type(e).__name__}: {e}"[:200]

    # ---------------------------------------------------------------- 出口自证
    def exit_ip(self, session_id: str, timeout: float = 20.0) -> str:
        """经该 session 查出口 IP（用于**自证走了 resin 随机出口**）。"""
        proxy = self.proxy_url(session_id)
        try:
            h = {"User-Agent": self.ua} if self.ua else {}
            r = httpx.get("https://api.ipify.org?format=json", proxy=proxy, timeout=timeout, headers=h)
            return str(r.json().get("ip") or r.text.strip())
        except Exception as e:  # noqa: BLE001
            return f"ERR:{type(e).__name__}"

    def local_ip(self) -> str:
        try:
            return httpx.get("https://api.ipify.org?format=json", timeout=10).json()["ip"]
        except Exception:  # noqa: BLE001
            return "unknown"

    def live_session(self, tag: str = "script", attempts: int = 3, reuse: str | None = None,
                     verify_exit: bool = True) -> tuple[str, str]:
        """返回 (session_id, proxy_url)。首页通的 session 才会返回；否则换新的重试。

        `verify_exit=True` 时额外自证出口：取该 session 的出口 IP 并**fail-closed**——
        出口 IP 与本机 IP 相同（说明没走代理）直接抛错，宁可不注册也不裸奔。
        """
        sid = reuse or self.new_session_id(tag)
        last = ""
        for i in range(attempts):
            if reuse and i == 0:
                pass
            else:
                sid = self.new_session_id(tag)
            ok, status, err = self.probe_home(sid)
            if ok:
                if verify_exit:
                    ip = self.exit_ip(sid)
                    mine = self.local_ip()
                    if ip.startswith("ERR:"):
                        last = f"exit_ip 探测失败 {ip}"
                        time.sleep(min(2 ** i, 8))
                        continue
                    if ip == mine:
                        raise SiteEgressError(
                            f"出口自证失败：出口 IP({ip}) == 本机 IP —— 请求没有走 resin，拒绝继续")
                    self.last_exit_ip = ip
                return sid, self.proxy_url(sid)
            last = err
            time.sleep(min(2 ** i, 8))
        raise SiteEgressError(f"站点 {self.host}：连续 {attempts} 次首页探针失败（最后错误：{last}）")

    # ---------------------------------------------------------------- 请求封装
    def client(self, session_id: str, **kw) -> httpx.Client:
        """带 resin 出口的 httpx.Client；脚本里所有站点请求都必须用它。

        **默认短超时**（connect 8s / read 20s，来自 config.scripts）：注册/签到这类非 LLM 流量
        不需要长超时，短超时能让失败尽快暴露、尽快换 resin 出口。
        """
        proxy = self.proxy_url(session_id)
        kw.setdefault("timeout", httpx.Timeout(connect=self.connect_timeout,
                                               read=self.read_timeout, write=self.read_timeout,
                                               pool=self.connect_timeout))
        kw.setdefault("follow_redirects", True)
        # ★ 2026-11-12：默认要求不压缩。个别站（vexapi.xyz）会发 gzip 体却不带
        #   Content-Encoding，害得所有脚本解析失败；identity 直接绕开这类坑。
        _hd = dict(kw.pop("headers", {}) or {})
        _hd.setdefault("Accept-Encoding", "identity")
        kw["headers"] = _hd
        if self.ua:
            hdrs = dict(kw.pop("headers", {}) or {})
            hdrs.setdefault("User-Agent", self.ua)      # 强制 UA（与框架一致）
            # ★ 2026-10-15：站点 caps 的静态追加头（如 x-opencode-client）
            for _k, _v in (sitecaps.caps_of(self.site).get("extra_headers") or {}).items():
                hdrs.setdefault(str(_k), str(_v))
            kw["headers"] = hdrs
        return httpx.Client(proxy=proxy, **kw)

    def guard_url(self, url: str) -> None:
        """防呆：脚本里若有人绕过本模块直连站点，这里会拦。"""
        if url.startswith("http://127.0.0.1") or url.startswith("http://localhost"):
            return
        if self.host in url and "proxy" not in url:
            raise SiteEgressError("禁止直连站点：请用 SiteEgress.client() / proxy_url() 走 resin 出口")

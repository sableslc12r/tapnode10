"""环境守卫 + 配置加载。

用户明确要求：框架本体必须能判断自己是在 Hermes 终端环境还是 executor 环境，
并**避免在 Hermes 环境运行**，同时提示进入 executor。

判定依据（都是**本机事实**，不走共享的 /workspace，避免被 FUSE 共享误导）：
  - executor  : user == 'executor' / uid == 10001 / 存在 /home/executor
  - green     : 存在 /services/apps/tap/.env-green 标记文件（迁移后生产位，root 权限可抓包）
  - hermes    : 存在 /home/hermeswebui/.hermes / user == 'hermeswebui' / 能 which hermes

实测（2026-10-07）：
  hermes WebUI 容器 : whoami=hermeswebui uid=10000 HOME=/home/hermeswebui
  executor          : whoami=executor   uid=10001 HOME=/home/executor
  两边互不可见对方的 /home 目录。
"""
from __future__ import annotations

import getpass
import os
import re
import shutil
import sys
from pathlib import Path

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

ENV_EXECUTOR = "executor"
ENV_GREEN = "green"          # 2026-10-10 生产位迁移到 Green（完整 Linux/root，可抓包）
ENV_HERMES = "hermes"
ENV_UNKNOWN = "unknown"

ENTER_HINT = """\
❌ 本框架必须运行在生产位（当前环境：{env}）。

生产位之一 Green（推荐，root，可抓包）：
  ssh -i ~/.hermes/skills/devops/warpgate-ops/assets/green_ed25519 root@100.64.0.8
  cd /services/apps/tap && bash bin/start.sh

生产位之二 executor（旧位，容器权限、不能抓包）：
  ssh -i /home/hermeswebui/.hermes/ssh/hermes_executor_ed25519 executor@hermes-executor
  cd /workspace/archive/token自动补充协议 && bash bin/start.sh
"""


def detect_env() -> str:
    try:
        user = getpass.getuser()
    except Exception:
        user = os.environ.get("USER", "")
    if os.path.isdir("/home/executor") and (user == "executor" or os.getuid() == 10001):
        return ENV_EXECUTOR
    # Green（100.64.0.8 / GreenCloud）：迁移后的生产位。用显式标记文件判定，
    # 不靠 hostname（可能变），也不靠共享盘（/workspace 是 FUSE，会误导）。
    if os.path.exists("/services/apps/tap/.env-green"):
        return ENV_GREEN
    if os.path.exists("/home/hermeswebui/.hermes") or user == "hermeswebui":
        return ENV_HERMES
    if shutil.which("hermes"):
        return ENV_HERMES
    return ENV_UNKNOWN


def require_executor(force: bool = False) -> None:
    # 允许两个生产位：executor（旧）与 green（迁移后）。
    env = detect_env()
    if env in (ENV_EXECUTOR, ENV_GREEN) or force:
        return
    sys.stderr.write(ENTER_HINT.format(env=env))
    raise SystemExit(3)


def load_config(path: str | Path) -> dict:
    import yaml

    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def decode_hex_or_plain(value: str) -> str:
    """凭据解码：`hex:<hex>` → 明文；**裸 hex 也识别**（兼容历史落库）。

    背景（2026-10-07 实测踩坑）：store 早期把 key 存成**裸 hex**（无前缀），
    而本函数只认 `hex:` 前缀 → 把 hex 文本当明文 key 发出去，
    站点回 401「Incorrect API key / 必须以 xxx_sk_ 开头」。
    现在两种形态都支持，且只有「纯 hex + 偶数长度 ≥32 + 解码后可打印」才当 hex 解。
    """
    if not isinstance(value, str):
        return value
    if value.startswith("hex:"):
        try:
            return bytes.fromhex(value[4:]).decode()
        except (ValueError, UnicodeDecodeError):
            # 2026-11-16 r947：历史上有把**明文 key 误加 `hex:` 前缀**落库的号
            # （实测 inferris.ai 9 条 / ai.trooply.ai 10 条）。此处直接 fromhex 会抛
            # ValueError → trace_all 的 one() 抛错 → 整轮 L2 家族检查 0.0 分钟即失败
            # （当日日志 78 次失败）。该形态下 `hex:` 之后就是明文，按明文返回即可。
            return value[4:]
    if len(value) >= 32 and len(value) % 2 == 0 and _HEX_RE.match(value):
        try:
            decoded = bytes.fromhex(value).decode("utf-8")
            if decoded.isprintable():
                return decoded
        except (ValueError, UnicodeDecodeError):
            pass
    return value

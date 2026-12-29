#!/usr/bin/env python3
"""计算本次 fork 发布使用的版本号，并写入 GITHUB_ENV。

策略：
  * 上游 versionCode 比 fork 已发布清单里的 versionCode 大 → 用上游的 versionCode，后缀从 -dns.1 开始；
  * 否则（强制重发 / 仅 fork 侧改动）→ 在 fork 上一个 versionCode 基础上 +1，后缀序号 +1；
  * versionName 统一形如 "2.6.204-dns.1"，tag 为 "v2.6.204-dns.1"。
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)

text = open("app/build.gradle.kts", encoding="utf-8").read()
code = int(re.search(r"^\s*versionCode\s*=\s*(\d+)\s*$", text, re.M).group(1))
name = re.search(r'^\s*versionName\s*=\s*"([^"]+)"\s*$', text, re.M).group(1)

try:
    prev = json.load(open("update/fork_update.json", encoding="utf-8"))
except Exception:
    prev = {}
prev_code = int(prev.get("versionCode") or 0)
m = re.search(r"-dns\.(\d+)$", str(prev.get("versionName") or ""))
prev_n = int(m.group(1)) if m else 0

if code > prev_code:
    fork_code, n = code, 1
else:
    fork_code, n = prev_code + 1, prev_n + 1
fork_name = f"{name}-dns.{n}"

env_file = os.environ.get("GITHUB_ENV")
if env_file:
    with open(env_file, "a", encoding="utf-8") as f:
        f.write(f"BASE_CODE={code}\nBASE_NAME={name}\nFORK_CODE={fork_code}\nFORK_NAME={fork_name}\n")
print(f"base={name}({code}) fork={fork_name}({fork_code})")
sys.exit(0)

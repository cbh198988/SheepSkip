#!/usr/bin/env python3
"""构建成功后，用实际 APK 的大小与 SHA-256 重写 update/fork_update.json。"""
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)

apk = sys.argv[1]
fork_name = os.environ["FORK_NAME"]
fork_code = int(os.environ["FORK_CODE"])
base_name = os.environ.get("BASE_NAME", "")
base_code = int(os.environ.get("BASE_CODE", "0") or 0)
repo = os.environ.get("GITHUB_REPOSITORY", "cbh198988/SheepSkip")

h = hashlib.sha256()
with open(apk, "rb") as f:
    for chunk in iter(lambda: f.read(1 << 20), b""):
        h.update(chunk)
size = os.path.getsize(apk)
sha = h.hexdigest()
url = f"https://github.com/{repo}/releases/download/v{fork_name}/{os.path.basename(apk)}"

try:
    old = json.load(open("update/fork_update.json", encoding="utf-8"))
    old_notes = old.get("notes") or ""
except Exception:
    old_notes = ""

notes = (
    f"基于上游羊跳跳 {base_name}（versionCode {base_code}）\n"
    "1、合并上游最新代码与规则；\n"
    "2、集成 ShieldDNS 本地 DNS 过滤（无需 root，底部「DNS」标签或 设置 → DNS 过滤 进入）：拦截规则、过滤订阅、自定义规则、按应用排除、查询日志、漏网域名观察；\n"
    "3、内置更新只从本 fork 发布页获取，已屏蔽羊跳跳官方更新源。"
)
if old_notes and base_code and base_code <= int(old.get("upstreamVersionCode") or 0) and "底部「DNS」" in old_notes:
    # 同一上游版本的强制重发：沿用原说明
    notes = old_notes

data = {
    "_comment": "羊跳跳 fork（DNS 过滤版）更新清单，由 GitHub Actions 发版时自动重写，请勿手改。",
    "versionCode": fork_code,
    "versionName": fork_name,
    "url": url,
    "size": size,
    "github_url": url,
    "sha256": sha,
    "notes": notes,
    "upstreamVersionName": base_name,
    "upstreamVersionCode": base_code,
}
with open("update/fork_update.json", "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False, indent=2)
    f.write("\n")
print(f"wrote update/fork_update.json: {fork_name} ({fork_code}) {size} bytes {sha[:12]}…")

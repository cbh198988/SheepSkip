#!/usr/bin/env python3
"""把 fork 的 DNS 过滤接入点幂等地打到羊跳跳上游代码上。

每次 GitHub Actions 合并上游新版后都会执行本脚本：
  * 若上游改动导致合并冲突、工作流已把冲突文件恢复成上游版本，本脚本负责重新打补丁；
  * 若合并干净完成，本脚本检测到补丁已在，直接跳过（幂等）。

所有锚点找不到时会以非零退出码失败，让工作流停在构建之前，避免发出没有 DNS 过滤的包。
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent

FORK_CERT = "f7c609d844605d9925ca9d6a010fc320e779802d6714337d27b849e9c8e14aee"
FORK_MANIFEST = "https://raw.githubusercontent.com/cbh198988/SheepSkip/main/update/fork_update.json"
FORK_MANIFEST_ALT = "https://github.com/cbh198988/SheepSkip/raw/refs/heads/main/update/fork_update.json"

errors: list[str] = []
patched: list[str] = []


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def write(rel: str, text: str) -> None:
    (ROOT / rel).write_text(text, encoding="utf-8")


def sub_once(rel: str, text: str, old: str, new: str, label: str) -> str:
    if new in text:
        return text
    if old in text:
        return text.replace(old, new, 1)
    errors.append(f"{rel}: 找不到锚点（{label}）")
    return text


def sub_regex(rel: str, text: str, pattern: str, repl: str, marker: str, label: str) -> str:
    if marker in text:
        return text
    new_text, n = re.subn(pattern, repl, text, count=1, flags=re.S)
    if n == 0:
        errors.append(f"{rel}: 找不到锚点（{label}）")
        return text
    return new_text


# ------------------------------------------------------------------ .gitignore
def patch_gitignore() -> None:
    rel = ".gitignore"
    t = read(rel)
    if "!update/fork_update.json" in t:
        return
    if "!update/sheepskip_update.json\n" in t:
        t = t.replace("!update/sheepskip_update.json\n",
                      "!update/sheepskip_update.json\n!update/fork_update.json\n", 1)
    else:
        t += "\n!update/fork_update.json\n"
    write(rel, t)
    patched.append(rel)



# ------------------------------------------------------------------ settings.gradle.kts
def patch_settings() -> None:
    rel = "settings.gradle.kts"
    t = read(rel)
    if ':shielddns' in t:
        return
    if 'include(":app")' in t:
        t = t.replace('include(":app")',
                      'include(":app")\n// 羊跳跳 DNS 过滤：ShieldDNS 的本地 DNS 过滤核心\ninclude(":shielddns")', 1)
    else:
        t += '\n// 羊跳跳 DNS 过滤：ShieldDNS 的本地 DNS 过滤核心\ninclude(":shielddns")\n'
    write(rel, t)
    patched.append(rel)


# ------------------------------------------------------------------ app/build.gradle.kts
def patch_app_gradle() -> None:
    rel = "app/build.gradle.kts"
    t = read(rel)
    if ':shielddns' in t:
        return
    m = re.search(r'^dependencies \{\n', t, flags=re.M)
    if not m:
        errors.append(f"{rel}: 找不到 dependencies {{ 块")
        return
    ins = '    // 本地 DNS 过滤模块（VPN 只接管 DNS 流量）\n    implementation(project(":shielddns"))\n'
    t = t[:m.end()] + ins + t[m.end():]
    write(rel, t)
    patched.append(rel)


# ------------------------------------------------------------------ SkipApp.kt
def patch_skip_app() -> None:
    rel = "app/src/main/java/com/sheepskip/app/SkipApp.kt"
    t = read(rel)
    if "com.shielddns.android.Prefs" in t:
        return
    anchor = re.search(r'^([ \t]*)KeepAliveDiagnostics\.record\(this, "process_created"\)\n', t, flags=re.M)
    if not anchor:
        errors.append(f"{rel}: 找不到 KeepAliveDiagnostics.record 进程创建记录")
        return
    ins = ("        // DNS 过滤引擎的偏好（独立 SharedPreferences，不影响羊跳跳自身的设置）\n"
           "        runCatching { com.shielddns.android.Prefs.ensureInit(this) }\n")
    t = t[:anchor.end()] + ins + t[anchor.end():]
    write(rel, t)
    patched.append(rel)


# ------------------------------------------------------------------ MainActivity.kt
def patch_main_activity() -> None:
    rel = "app/src/main/java/com/sheepskip/app/MainActivity.kt"
    t = read(rel)
    orig = t

    # 1) 页面状态 + 通知入口流
    anchor = re.search(r'^([ \t]*)var showDiagnostics by rememberSaveable \{ mutableStateOf\(false\) \}\n', t, flags=re.M)
    if anchor and "var showDns by rememberSaveable" not in t:
        ind = anchor.group(1)
        ins = (f"{ind}var showDns by rememberSaveable {{ mutableStateOf(false) }}\n"
               f"{ind}val dnsOpenRequest by com.sheepskip.app.ui.pages.DnsFilterEntry.open.collectAsState()\n"
               f"{ind}LaunchedEffect(dnsOpenRequest) {{ if (dnsOpenRequest) {{ showDns = true; com.sheepskip.app.ui.pages.DnsFilterEntry.open.value = false }} }}\n")
        t = t[:anchor.end()] + ins + t[anchor.end():]

    # 2) 直接跳转（学习快照 / AI 直标）时收起 DNS 页
    if "showDiagnostics = false; showHomeFaq = false" in t and "showDiagnostics = false; showDns = false; showHomeFaq = false" not in t:
        t = t.replace("showDiagnostics = false; showHomeFaq = false",
                      "showDiagnostics = false; showDns = false; showHomeFaq = false", 1)

    # 3) 系统返回键
    if "|| showDiagnostics || showHomeFaq ||" in t:
        t = t.replace("|| showDiagnostics || showHomeFaq ||", "|| showDiagnostics || showDns || showHomeFaq ||", 1)
    if "showDiagnostics -> showDiagnostics = false" in t and "showDns -> showDns = false" not in t:
        t = re.sub(r'^([ \t]*)showDiagnostics -> showDiagnostics = false\n',
                   r'\1showDns -> showDns = false\n\1showDiagnostics -> showDiagnostics = false\n', t, count=1, flags=re.M)

    # 4) 双击回顶的 pointerInput keys
    if "showDiagnostics, showHomeFaq, statementKind) {\n                detectTapGestures" in t and "showDiagnostics, showDns, showHomeFaq" not in t:
        t = t.replace("showDiagnostics, showHomeFaq, statementKind) {\n                detectTapGestures",
                      "showDiagnostics, showDns, showHomeFaq, statementKind) {\n                detectTapGestures", 1)

    # 5) AnimatedContent 的 extraPage 编号：14 预留给 DNS 过滤页
    if "extraPage = if (showHomeFaq) 9 else" in t and "if (showDns) 14 else" not in t:
        t = t.replace("extraPage = if (showHomeFaq) 9 else", "extraPage = if (showDns) 14 else if (showHomeFaq) 9 else", 1)

    # 6) 页面分支
    if "extraPage == 14" not in t:
        m = re.search(r'^([ \t]*)\} else if \(extraPage == 13\) \{\n', t, flags=re.M)
        if m:
            ind = m.group(1)
            ins = (f"{ind}}} else if (extraPage == 14) {{\n"
                   f"{ind}    com.sheepskip.app.ui.pages.DnsFilterPage(isCurrent = showDns, onBack = {{ showDns = false }})\n")
            t = t[:m.start()] + ins + t[m.start():]
        else:
            errors.append(f"{rel}: 找不到 extraPage == 13 分支")

    # 7) AboutPage 传 onOpenDns
    if "onOpenDns = { showDns = true }" not in t:
        m = re.search(r'onOpenDiagnostics = \{ showDiagnostics = true \}\)', t)
        if m:
            t = t[:m.start()] + "onOpenDiagnostics = { showDiagnostics = true },\n                                onOpenDns = { showDns = true })" + t[m.end():]
        else:
            errors.append(f"{rel}: 找不到 AboutPage(onOpenDiagnostics = ...) 调用")

    # 8) mainPage 判断
    if "!showDiagnostics && !showHomeFaq &&" in t:
        t = t.replace("!showDiagnostics && !showHomeFaq &&", "!showDiagnostics && !showDns && !showHomeFaq &&", 1)

    # 9) VPN 通知点回来的入口
    if 'getBooleanExtra("open_dns_filter"' not in t:
        m = re.search(r'private fun readDirectMarkDestination\(intent: Intent\?\) \{\n', t)
        if m:
            ins = ('        if (intent?.getBooleanExtra("open_dns_filter", false) == true) {\n'
                   '            com.sheepskip.app.ui.pages.DnsFilterEntry.open.value = true\n'
                   '            intent.removeExtra("open_dns_filter")\n'
                   '        }\n')
            t = t[:m.end()] + ins + t[m.end():]
        else:
            errors.append(f"{rel}: 找不到 readDirectMarkDestination")

    if t != orig:
        write(rel, t)
        patched.append(rel)


# ------------------------------------------------------------------ AboutPage.kt
def patch_about_page() -> None:
    rel = "app/src/main/java/com/sheepskip/app/ui/pages/AboutPage.kt"
    t = read(rel)
    orig = t

    if "onOpenDns: () -> Unit" not in t:
        m = re.search(r'onOpenDiagnostics: \(\) -> Unit = \{\}\n\)', t)
        if m:
            t = t[:m.start()] + "onOpenDiagnostics: () -> Unit = {},\n    onOpenDns: () -> Unit = {}\n)" + t[m.end():]
        else:
            errors.append(f"{rel}: 找不到 AboutPage 的 onOpenDiagnostics 参数")

    if 'title = "DNS 过滤"' not in t:
        m = re.search(r'^([ \t]*)SettingRow\(title = "更新日志"', t, flags=re.M)
        if m:
            ind = m.group(1)
            row = (f'{ind}SettingRow(\n'
                   f'{ind}    title = "DNS 过滤",\n'
                   f'{ind}    subtitle = "本地拦截广告域名，无需 root",\n'
                   f'{ind}    trailing = {{ Icon(Icons.Outlined.ChevronRight, contentDescription = null, tint = c.textTertiary) }},\n'
                   f'{ind}    onClick = onOpenDns\n'
                   f'{ind})\n'
                   f'{ind}LSHorizontalDivider()\n')
            t = t[:m.start()] + row + t[m.start():]
        else:
            errors.append(f"{rel}: 找不到「更新日志」SettingRow")

    if t != orig:
        write(rel, t)
        patched.append(rel)


# ------------------------------------------------------------------ SignatureCheck.kt
def patch_signature_check() -> None:
    rel = "app/src/main/java/com/sheepskip/app/data/SignatureCheck.kt"
    t = read(rel)
    orig = t

    if "FORK_CERT_SHA256" not in t:
        m = re.search(r'(internal const val LEGACY_CERT_SHA256 =\n[ \t]*"[0-9a-f]{64}"\n)', t)
        if m:
            ins = (f'\n    /**\n'
                   f'     * 本 fork 的发布证书（fork 维护者生成的 RSA 4096 证书，SHA-256 见下）。\n'
                   f'     * fork 自签 APK 用这张证书；上游官方证书仍保留信任，便于同步上游代码。\n'
                   f'     */\n'
                   f'    internal const val FORK_CERT_SHA256 =\n'
                   f'        "{FORK_CERT}"\n')
            t = t[:m.end()] + ins + t[m.end():]
        else:
            errors.append(f"{rel}: 找不到 LEGACY_CERT_SHA256 常量")

    # 33+ 分支：当前证书直接信任 fork 证书
    if "if (sdkInt >= TIER_SPLIT_SDK) {" in t and "current.contains(FORK_CERT_SHA256)" not in t.split("} else {")[0]:
        t = t.replace("if (sdkInt >= TIER_SPLIT_SDK) {\n            current.contains(CURRENT_CERT_SHA256) ||",
                      "if (sdkInt >= TIER_SPLIT_SDK) {\n            current.contains(FORK_CERT_SHA256) ||\n                current.contains(CURRENT_CERT_SHA256) ||", 1)
    # 24-32 分支
    if "current.contains(FORK_CERT_SHA256)" in t:
        first, sep, rest = t.partition("} else {")
        if sep and "current.contains(FORK_CERT_SHA256)" not in rest.split("\n        }", 1)[0]:
            old = "current.contains(LEGACY_CERT_SHA256) || current.contains(CURRENT_CERT_SHA256)"
            if old in rest:
                rest = rest.replace(old, "current.contains(FORK_CERT_SHA256) ||\n                " + old, 1)
                t = first + sep + rest
            else:
                errors.append(f"{rel}: 找不到 24-32 分支的 certTrusted 判断")

    if t != orig:
        write(rel, t)
        patched.append(rel)
    if "FORK_CERT_SHA256" not in t or t.count("current.contains(FORK_CERT_SHA256)") < 2:
        errors.append(f"{rel}: fork 证书未完整加入 certTrusted 的两个分支")


# ------------------------------------------------------------------ UpdateChecker.kt
def patch_update_checker() -> None:
    rel = "app/src/main/java/com/sheepskip/app/engine/UpdateChecker.kt"
    t = read(rel)
    orig = t

    t = sub_regex(rel, t,
                  r'const val DEFAULT_UPDATE_URL = "[^"\n]*"',
                  f'const val DEFAULT_UPDATE_URL = "{FORK_MANIFEST}"',
                  "cbh198988/SheepSkip/main/update/fork_update.json",
                  "DEFAULT_UPDATE_URL")
    t = sub_regex(rel, t,
                  r'private const val GITHUB_MANIFEST = "[^"\n]*"',
                  f'private const val GITHUB_MANIFEST = "{FORK_MANIFEST_ALT}"',
                  "cbh198988/SheepSkip/raw/refs/heads/main/update/fork_update.json",
                  "GITHUB_MANIFEST")
    rel_fork_dl = "https://github.com/cbh198988/SheepSkip/releases/download/"
    if rel_fork_dl not in t:
        # 在官方 release 下载前缀的校验后追加 fork 前缀，让 fork 包也走镜像加速
        m = re.search(r'(\n[ \t]*\} \?: original\.takeIf \{\n)([ \t]*// Only the official attachment naming contract)', t)
        if m:
            ind = re.search(r'\n([ \t]*)\} \?: original', m.group(1)).group(1)
            ins = (f"\n{ind}}} ?: original.takeIf {{\n"
                   f"{ind}    it.startsWith(\"{rel_fork_dl}\") && it.endsWith(\".apk\")\n")
            t = t[:m.start()] + ins + t[m.start():]
        else:
            errors.append(f"{rel}: 找不到 downloadSources 的官方 release 前缀判断")

    if t != orig:
        write(rel, t)
        patched.append(rel)


def main() -> int:
    patch_settings()
    patch_gitignore()
    patch_app_gradle()
    patch_skip_app()
    patch_main_activity()
    patch_about_page()
    patch_signature_check()
    patch_update_checker()

    if patched:
        print("已重新打补丁: " + ", ".join(patched))
    else:
        print("DNS 集成补丁已全部就位，无需改动")

    if errors:
        print("以下锚点未找到（上游可能重构了相关代码，请人工处理后重跑）：", file=sys.stderr)
        for e in errors:
            print("  - " + e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

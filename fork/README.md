# SheepSkip Fork（集成 ShieldDNS 的 DNS 过滤广告版）

本仓库是 [Daoqingjun/SheepSkip](https://github.com/Daoqingjun/SheepSkip)（羊跳跳）的个人 fork，在完全保留羊跳跳原有界面（Compose / Material3 / Ls 主题）的前提下，额外集成了 **ShieldDNS 本地 DNS 过滤**，并通过 GitHub Actions 持续自动合并上游新版、重新集成 DNS 部分、构建签名并发布新版本。

## 功能变化

- 设置 → 日志 → **DNS 过滤** 进入 DNS 过滤页（防护运行时会显示「羊跳跳 DNS 防护」常驻通知，点击可直达该页）
- 支持：防护开关（授权 VPN 后只接管 DNS 流量）、拦截模式（NXDOMAIN / 0.0.0.0 / NODATA）、缓存（内存 + 落盘持久化，重启后 TTL 内仍可复用）、别名链拦截、接管公共解析器、查询日志（紧凑单行列表，拦截红标 / 放行绿标 / 缓存灰标，长按域名可写入「拦截此域名 / 放行此域名」规则）、运行概况（含别名链拦截 / 兜底应答 / 上游失败统计）、7 天拦截统计、过滤订阅（内置策略 + 自定义订阅）、自定义规则、按应用排除、漏网域名观察
- 规则增强：支持 `$important` 高优先级、`$badfilter` 在同订阅内撤销规则、`$dnstype=` 按查询类型匹配（含 `~` 取反）、`$denyallow=`；订阅导入自动去重并统计重复/撤销条数，自定义规则区提供「规则测试」
- 被其他 VPN 顶掉或系统撤销 VPN 后自动转为「待命」：有其他 VPN 时让位不抢通道（每 5 秒探测一次，最多等 15 分钟），对方断开后自动恢复防护；可在 DNS 页「拦截设置 → 被系统断开后自动重连」关闭
- DNS 通知省电：息屏时不刷新通知、不保留刷新定时任务，亮屏后立即补刷；防护本身不受影响
- DNS 缓存持久化：缓存应答写入应用私有缓存文件（最多 8000 条 / 4MB），停止防护前与变动后约 1 分钟自动落盘，重启进程或设备后按剩余 TTL 恢复；切换上游、重载规则或关闭缓存时清空内存与落盘缓存
- 网络范围：VPN 接管、公共解析器接管与 SNI 增强**仅对 IPv4 生效**；IPv6 流量（包括 AAAA 记录对应的 IPv6 连接、写死的 IPv6 DNS）不进入本 VPN，也不会被过滤
- SNI 增强开启时，遇到 ECH（加密 ClientHello）或超过 64KB 的异常 ClientHello 会直接阻断连接（客户端回退明文 SNI 时会多一个 RTT），避免用假名/填充绕过规则
- 原有的跳过广告、无障碍/Shizuku 特权、规则、记录、设置等界面与行为保持不变

## 仓库结构（fork 自己维护的部分）

| 路径 | 作用 |
|---|---|
| `shielddns/` | DNS 过滤核心库（从 ShieldDNS 1.3.14 抽取，去掉旧 View UI 与跳过广告部分） |
| `app/src/main/java/com/sheepskip/app/ui/pages/DnsFilterPage.kt` | 羊跳跳风格的 DNS 过滤页（Compose） |
| `fork/apply_integration.py` | 幂等地把 DNS 接入点打进上游文件（gitignore / settings / app 依赖 / SkipApp / MainActivity / AboutPage / SignatureCheck / UpdateChecker） |
| `fork/next_version.py`、`fork/write_manifest.py` | CI 计算 fork 版本号、重写更新清单 |
| `fork/payload/part-*` | 首次运行时由 CI 解压还原 `shielddns/` 与 `DnsFilterPage.kt` 的压缩分片（还原后自动删除） |
| `fork-signing/keystore.b64` | fork 自签证书（base64 编码的 JKS），供 Actions 自动签名 |
| `update/fork_update.json` | fork 自己的更新清单（自动生成，**不要手改上游的 `update/sheepskip_update.json`**） |
| `.github/workflows/sync-upstream.yml` | 定时/手动/推送触发：合并上游 → 重打补丁 → 构建 → 发布 Release → 更新清单 |

对上游原有文件的改动只有上面「DNS 接入点」这几处小补丁，其余都是新增文件，以减少上游更新时的冲突面。

## 自动合并与发布流程

`.github/workflows/sync-upstream.yml` 每 3 小时检查一次 `Daoqingjun/SheepSkip:main`（也可在 Actions 页面手动 `Run workflow`，勾选 `force` 可强制重发）：

1. 首次运行：解出 `fork/payload/part-*` 得到 `shielddns/` 与 `DnsFilterPage.kt`，并执行 `apply_integration.py` 给上游文件打补丁，提交到 `main`
2. `git fetch upstream main`，若上游无新提交则跳过；有则 `git merge upstream/main`
3. 若合并冲突：冲突文件先取上游版本，再执行 `python3 fork/apply_integration.py` 重新打上所有 DNS 集成补丁（脚本找不到锚点会报错并中止，不会发出没有 DNS 过滤的包）
4. 计算 fork 版本：`versionName = <上游版本>-dns.<序号>`，`versionCode` 取上游或在上次 fork 版本上 +1（仅构建时临时修改，不提交）
5. 用 fork 证书签名构建 `:app:assembleRelease`
6. 提交合并结果与新的 `update/fork_update.json` 到 `main`，并创建 GitHub Release（tag `v<versionName>`，附 APK）
7. 应用内「检查更新」默认读取 `update/fork_update.json`，下载后按 `SignatureCheck` 校验（已信任 fork 证书），可直接覆盖安装升级

## 签名说明

- fork 使用**自己的**发布证书（RSA 4096，SHA-256 `f7c609d8…8e14aee`），与上游官方证书不同，所以不能直接覆盖安装上游官方版（需先卸载官方版再装本 fork 版）。
- 为了在**不手动配置任何 Secrets** 的情况下也能自动出包，默认把证书以 base64 放在仓库 `fork-signing/keystore.b64`（默认密码写在 workflow 中）。这意味着仓库的任何人拿到它都能签出同签名安装包，适合个人自用仓库。
- 想更安全：自己 `keytool -genkeypair` 生成新的 JKS（alias 必须为 `sheepskip`），把 base64 存到 Actions Secrets `FORK_KEYSTORE_BASE64`、密码存到 `FORK_STORE_PASSWORD` / `FORK_KEY_PASSWORD`，把 `SignatureCheck.FORK_CERT_SHA256` 改成新证书的 SHA-256，并删除仓库内的 `fork-signing/keystore.b64`。workflow 会优先使用 Secrets 中的证书。

## 上游更新时如果 CI 失败怎么办

`fork/apply_integration.py` 失败时会列出找不到的锚点（说明上游重构了对应代码）。按提示把对应补丁手工合到上游新代码里，再 `git push` 即可；push 到 `fork/**`、`shielddns/**` 会自动触发重新构建发布。

<h1 align="center">羊跳跳 · SheepSkip · DNS 过滤版</h1>

<p align="center"><b>开屏广告，一跳即走；再加上本地 DNS 过滤</b></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--only-3da639?style=flat-square" alt="License: GPL-3.0-only"></a>
  <img src="https://img.shields.io/badge/Android-7.0%2B-3ddc84?style=flat-square" alt="Android 7.0+">
  <img src="https://img.shields.io/badge/ABI-arm64--v8a-orange?style=flat-square" alt="arm64-v8a">
</p>

---

本仓库是 [Daoqingjun/SheepSkip（羊跳跳）](https://github.com/Daoqingjun/SheepSkip) 的第三方 fork，只做两件事：**跟随上游自动同步**，以及在羊跳跳里**加入本地 DNS 过滤**。

## 关于羊跳跳

跳过广告相关的全部功能——无障碍/Shizuku 自动化、GKD 规则引擎、规则订阅、跳过记录、界面与交互——**完全照搬自 [羊跳跳](https://github.com/Daoqingjun/SheepSkip)**，本仓库没有改动其核心逻辑。

- 跳过广告用不了、跳过误触、规则问题：请去 **[羊跳跳项目](https://github.com/Daoqingjun/SheepSkip/issues) 反馈**，不要在本仓库提。
- 感谢羊跳跳作者 **Daoqingjun** 的持续维护与开源，也感谢 [GKD](https://github.com/gkd-kit/gkd) 作者及规则订阅维护者。

## 本仓库新增了什么：本地 DNS 过滤

在底部导航「设置」左边多了一个「DNS」标签页（设置页里也保留入口），集成自 **ShieldDNS** 的本地 DNS 过滤核心：通过系统 `VpnService` 只接管 DNS 流量，**不需要 root**，命中广告域名规则就直接拦截，其余流量不经过 VPN。

- 一键开关；支持规则订阅、内置广告策略与自定义拦截/放行规则
- 查询日志可查看每次放行/拦截，并能从日志直接加规则
- 可按应用绕过，避免影响个别业务（如银行、支付、内网应用）

**优点**

- 不用 root、不用 Shizuku，开启即用
- 只接管 DNS，不代理全部流量，对网速影响很小
- 域名级拦截对浏览器、内嵌 WebView、绝大多数 App 的广告域名都生效，和羊跳跳的「点跳过」互补
- 规则可订阅更新、可自定义、可查看日志排查误拦截

**缺点与局限**

- 只能按域名拦截：广告与正常内容共用域名时可能误伤（可加放行规则）
- 无法拦截已缓存、写死 IP 或走私有 DoH 的广告，也拦不住页面内动态加载的广告素材
- 开启时系统状态栏会显示 VPN 图标（Android 使用 VPN 通道的机制），个别机型可能略增耗电
- 少数 App 检测到 VPN 会限制使用，可用「按应用绕过」排除
- 过滤效果取决于规则订阅的维护质量

## 下载与更新

- 到 [Releases](../../releases) 下载最新 APK（文件名形如 `SheepSkip-<版本>-dns.N.apk`）
- 应用内更新检查指向本仓库的 `update/fork_update.json`，只会在本 fork 的发布版之间升级
- 本 fork 使用自己的签名证书，与官方羊跳跳签名不同：**从官方版切过来（或切回去）需要先卸载重装**，本地数据会清空，建议先备份

## 上游同步与自动发布

仓库内置 GitHub Actions（`.github/workflows/sync-upstream.yml`）：

1. 每 3 小时检查一次上游 `Daoqingjun/SheepSkip` 的 `main`
2. 有更新就合并；若有冲突，冲突文件取上游版本，再由 `fork/apply_integration.py` 幂等重打 DNS 集成补丁
3. 用 fork 证书签名构建 Release、发布新版本并更新更新清单；补丁锚点失效时工作流会直接失败，不会发出缺少 DNS 功能的包

## 许可证

本仓库沿用上游的 **GPL-3.0-only**，全文见 [LICENSE](LICENSE)。羊跳跳、内联的 GKD 代码与规则订阅版权归各自作者所有；
本仓库的新增代码（`shielddns/`、`DnsFilterPage` 及集成脚本）同样以 GPL-3.0-only 发布。

package com.sheepskip.app.ui.pages

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.core.content.ContextCompat
import com.shielddns.android.BuiltinRules
import com.shielddns.android.BypassApps
import com.shielddns.android.DailyStats
import com.shielddns.android.DnsRuleTest
import com.shielddns.android.DnsVpnService
import com.shielddns.android.Observe
import com.shielddns.android.Prefs
import com.shielddns.android.RuleActions
import com.shielddns.android.RuleLint
import com.shielddns.android.Stats
import com.shielddns.android.SubEdit
import com.shielddns.android.SubEntry
import com.shielddns.android.SubStore
import com.shielddns.android.Upstreams
import com.sheepskip.app.ui.ChoiceChip
import com.sheepskip.app.ui.GreenGradientCard
import com.sheepskip.app.ui.GreenPill
import com.sheepskip.app.ui.LSCard
import com.sheepskip.app.ui.LSHorizontalDivider
import com.sheepskip.app.ui.LSSwitch
import com.sheepskip.app.ui.LsAlertDialog
import com.sheepskip.app.ui.LsBarChart
import com.sheepskip.app.ui.NeutralPill
import com.sheepskip.app.ui.OutlinePill
import com.sheepskip.app.ui.PageHeader
import com.sheepskip.app.ui.SectionHeader
import com.sheepskip.app.ui.SettingRow
import com.sheepskip.app.ui.SubpageHeader
import com.sheepskip.app.ui.SubpageIntro
import com.sheepskip.app.ui.TinyBadge
import com.sheepskip.app.ui.theme.LsSpace
import com.sheepskip.app.ui.theme.ls
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID

object DnsFilterEntry {
    val open = kotlinx.coroutines.flow.MutableStateFlow(false)
}

private fun fmtTime(t: Long): String =
    if (t <= 0L) "从未" else SimpleDateFormat("MM-dd HH:mm", Locale.CHINA).format(Date(t))

private fun fmtDay(key: String): String = key.takeLast(5).replace('-', '/')

private fun toast(ctx: android.content.Context, msg: String) {
    android.widget.Toast.makeText(ctx, msg, android.widget.Toast.LENGTH_SHORT).show()
}

@OptIn(androidx.compose.foundation.ExperimentalFoundationApi::class)
@Composable
internal fun DnsFilterPage(
    isCurrent: Boolean,
    onBack: () -> Unit,
    /* fork：底部 DNS 标签页模式（不显示返回箭头、标题由外层 CollapsingTitle 绘制） */
    tabMode: Boolean = false,
    scroll: LazyListState = rememberLazyListState()
) {
    val c = ls
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    Prefs.ensureInit(context)

    var tick by remember { mutableIntStateOf(0) }
    LaunchedEffect(isCurrent) {
        while (isCurrent) {
            delay(1000)
            tick++
        }
    }
    LaunchedEffect(Unit) { Prefs.ensureInit(context) }

    var subsVersion by remember { mutableIntStateOf(0) }
    var customDraft by remember { mutableStateOf(Prefs.customRules) }
    var customMsg by remember { mutableStateOf("") }
    var logFilter by remember { mutableIntStateOf(0) }
    var logActionHost by remember { mutableStateOf<String?>(null) }

    val vpnPermission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == Activity.RESULT_OK) {
            ContextCompat.startForegroundService(context, DnsVpnService.startIntent(context))
        } else {
            toast(context, "需要 VPN 授权才能开启 DNS 过滤")
        }
    }
    val notifPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
    fun startProtection() {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        val prepare = VpnService.prepare(context)
        if (prepare != null) vpnPermission.launch(prepare)
        else ContextCompat.startForegroundService(context, DnsVpnService.startIntent(context))
    }
    fun stopProtection() {
        DnsVpnService.stop(context)
    }

    val running = tick.let { Stats.running && DnsVpnService.isRunning() }
    val vpnUp = Stats.vpnUp
    val total = Stats.total.get()
    val blocked = Stats.blocked.get()
    val cached = Stats.cached.get()
    val failed = Stats.failed.get()
    val chainBlocked = Stats.cnameBlocked.get()
    val staleServed = Stats.staleServed.get()
    val upstreamFails = Stats.upstreamFails.get()
    val rules = Stats.rules
    val days = remember(tick) { DailyStats.snapshot(7) }

    var showEdit by remember { mutableStateOf(false) }
    var editNew by remember { mutableStateOf(false) }
    var editId by remember { mutableStateOf("") }
    var editName by remember { mutableStateOf("") }
    var editUrl by remember { mutableStateOf("") }
    var editErr by remember { mutableStateOf<String?>(null) }
    var subBusy by remember { mutableStateOf(false) }
    var builtinBusy by remember { mutableStateOf(false) }

    fun updateOne(sub: SubEntry) {
        subBusy = true
        var dupCount = 0
        var badCount = 0
        SubStore.refreshAll(context, listOf(sub), { u ->
            if (u.ok) {
                dupCount = u.duplicates
                badCount = u.badfiltered
            }
        }, { changed, _, fail ->
            Prefs.saveSubs(SubStore.mergeInto(Prefs.loadSubs(), listOf(sub)))
            Handler(Looper.getMainLooper()).post {
                subBusy = false
                subsVersion++
                DnsVpnService.reloadIfRunning(context)
                val extra = buildString {
                    if (dupCount > 0) append(" · 已去重 $dupCount 条")
                    if (badCount > 0) append(" · badfilter 撤销 $badCount 条")
                }
                toast(
                    context,
                    if (fail > 0) "「${sub.name}」更新失败，保留原有规则"
                    else "「${sub.name}」${sub.count} 条规则$extra · ${if (changed > 0) "已更新" else "已是最新"}"
                )
            }
        })
    }

    fun updateAll() {
        if (subBusy || builtinBusy) return
        builtinBusy = true
        BuiltinRules.update(context) { ok, count, changed, err ->
            Prefs.builtinCount = if (ok) count else Prefs.builtinCount
            Handler(Looper.getMainLooper()).post {
                builtinBusy = false
                subsVersion++
                DnsVpnService.reloadIfRunning(context)
                toast(context, if (ok) "内置策略 ${if (changed) "已更新" else "已是最新"}（$count 条）" else "内置策略更新失败：${err ?: "网络不可用"}")
            }
        }
        val subs = Prefs.loadSubs()
        if (subs.isNotEmpty()) {
            subBusy = true
            var dupSum = 0
            var badSum = 0
            SubStore.refreshAll(context, subs, { u ->
                if (u.ok) {
                    dupSum += u.duplicates
                    badSum += u.badfiltered
                }
            }, { changed, unchanged, fail ->
                Prefs.saveSubs(SubStore.mergeInto(Prefs.loadSubs(), subs))
                Handler(Looper.getMainLooper()).post {
                    subBusy = false
                    subsVersion++
                    DnsVpnService.reloadIfRunning(context)
                    val extra = buildString {
                        if (dupSum > 0) append("，去重 $dupSum 条")
                        if (badSum > 0) append("，badfilter 撤销 $badSum 条")
                    }
                    toast(
                        context,
                        when {
                            fail > 0 -> "更新 $changed 条，失败 $fail 条$extra"
                            changed > 0 -> "已更新 $changed 条订阅$extra"
                            else -> "$unchanged 条订阅已是最新$extra"
                        }
                    )
                }
            })
        }
    }

    var showUpstream by remember { mutableStateOf(false) }
    var upMode by remember { mutableStateOf(Prefs.upstreamMode) }
    var upCustom by remember { mutableStateOf(Prefs.customUpstream) }
    var upErr by remember { mutableStateOf<String?>(null) }

    var showBypass by remember { mutableStateOf(false) }
    var bypassSel by remember { mutableStateOf(Prefs.bypassPackages) }
    var bypassApps by remember { mutableStateOf<List<Pair<String, String>>>(emptyList()) }
    LaunchedEffect(showBypass) {
        if (showBypass) {
            bypassSel = Prefs.bypassPackages
            bypassApps = withContext(Dispatchers.IO) {
                val pm = context.packageManager
                val intent = android.content.Intent(android.content.Intent.ACTION_MAIN).addCategory(android.content.Intent.CATEGORY_LAUNCHER)
                pm.queryIntentActivities(intent, 0).mapNotNull { ri ->
                    val pkg = ri.activityInfo?.packageName ?: return@mapNotNull null
                    pkg to (ri.loadLabel(pm)?.toString() ?: pkg)
                }.distinctBy { it.first }
            }
        }
    }

    var showHelp by remember { mutableStateOf(false) }
    var showRuleTest by remember { mutableStateOf(false) }
    var ruleTestHost by remember { mutableStateOf("") }
    var ruleTestType by remember { mutableIntStateOf(1) }
    var ruleTestBusy by remember { mutableStateOf(false) }
    var ruleTestResult by remember { mutableStateOf<String?>(null) }
    var showObserve by remember { mutableStateOf(false) }
    var observeStartedAt by remember { mutableStateOf(0L) }
    var observeCandidates by remember { mutableStateOf<List<Observe.Candidate>>(emptyList()) }

    BackHandler(enabled = isCurrent && !tabMode) { onBack() }

    // 页面正文：标签页模式与二级页模式共用同一份列表项
    val listBody: LazyListScope.() -> Unit = {

            item {
                if (!tabMode) SubpageIntro("本地 DNS 过滤：不用 root，只接管 DNS 流量，命中广告规则直接拦截，其余流量完全不经过 VPN。")
                GreenGradientCard(horizontalPadding = 14.dp) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                when {
                                    running && vpnUp -> "DNS 防护运行中"
                                    running -> "正在建立 VPN…"
                                    else -> "DNS 防护已暂停"
                                },
                                fontSize = 20.sp,
                                fontWeight = FontWeight.Bold,
                                color = c.heroCardTitle
                            )
                            Spacer(Modifier.height(4.dp))
                            Text(
                                when {
                                    running && vpnUp -> "已拦截 $blocked 次 · 生效规则 $rules 条"
                                    running -> "正在等待系统建立 VPN 通道"
                                    else -> "打开开关后授权 VPN，即可开始过滤广告域名"
                                },
                                fontSize = 12.sp,
                                color = c.heroCardMuted
                            )
                        }
                        LSSwitch(checked = running, hero = true) { on ->
                            if (on) startProtection() else stopProtection()
                        }
                    }
                    if (Stats.lastError.isNotEmpty() && !running) {
                        Spacer(Modifier.height(8.dp))
                        Text("上次失败：${Stats.lastError}", fontSize = 12.sp, color = c.heroCardMuted)
                    }
                    if (Stats.notice.isNotEmpty() && running) {
                        Spacer(Modifier.height(8.dp))
                        Text(Stats.notice, fontSize = 12.sp, color = c.heroCardMuted)
                    }
                }
                Spacer(Modifier.height(LsSpace.groupBefore))
            }

            item {
                SectionHeader("运行概况")
                Spacer(Modifier.height(LsSpace.groupAfter))
                LSCard {
                    SettingRow(title = "今日拦截", trailing = { Text("${days.lastOrNull()?.blocked ?: 0} 次", fontSize = 14.sp, color = c.textSecondary) })
                    LSHorizontalDivider()
                    SettingRow(title = "本次运行查询", trailing = { Text("$total 次", fontSize = 14.sp, color = c.textSecondary) })
                    LSHorizontalDivider()
                    SettingRow(title = "已拦截", trailing = { Text("$blocked 次", fontSize = 14.sp, color = c.textSecondary) })
                    LSHorizontalDivider()
                    SettingRow(title = "别名链拦截", trailing = { Text("$chainBlocked 次", fontSize = 14.sp, color = c.textSecondary) })
                    LSHorizontalDivider()
                    SettingRow(title = "拦截率", trailing = { Text(Stats.blockRateText(), fontSize = 14.sp, color = c.textSecondary) })
                    LSHorizontalDivider()
                    SettingRow(title = "缓存命中", trailing = { Text("$cached 次", fontSize = 14.sp, color = c.textSecondary) })
                    LSHorizontalDivider()
                    SettingRow(
                        title = "兜底应答",
                        subtitle = "上游失败时用过期缓存顶替应答",
                        trailing = { Text("$staleServed 次", fontSize = 14.sp, color = c.textSecondary) }
                    )
                    LSHorizontalDivider()
                    SettingRow(title = "上游失败", trailing = { Text("$upstreamFails 次", fontSize = 14.sp, color = c.textSecondary) })
                    LSHorizontalDivider()
                    SettingRow(title = "运行时长", trailing = { Text(Stats.uptimeShort(), fontSize = 14.sp, color = c.textSecondary) })
                    LSHorizontalDivider()
                    SettingRow(
                        title = "上游 DNS",
                        subtitle = Stats.upstreamText,
                        trailing = { OutlinePill("设置", onClick = {
                            upMode = Prefs.upstreamMode; upCustom = Prefs.customUpstream; upErr = null; showUpstream = true
                        }, small = true) }
                    )
                }
                Spacer(Modifier.height(LsSpace.groupBefore))
            }

            item {
                SectionHeader("近 7 天拦截", trailing = { Text("共 ${days.sumOf { it.blocked }} 次", color = c.textTertiary, fontSize = 12.sp) })
                Spacer(Modifier.height(LsSpace.groupAfter))
                LSCard {
                    LsBarChart(
                        values = days.map { it.blocked.toInt() },
                        labels = days.map { fmtDay(it.date) }
                    )
                }
                Spacer(Modifier.height(LsSpace.groupBefore))
            }

            item {
                SectionHeader("拦截设置")
                Spacer(Modifier.height(LsSpace.groupAfter))
                LSCard {
                    Text("命中规则时的应答方式", fontSize = 14.sp, fontWeight = FontWeight.Medium, color = c.textHeading)
                    Spacer(Modifier.height(8.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        val mode = tick.let { Prefs.blockMode }
                        listOf("nxdomain" to "NXDOMAIN", "zero" to "0.0.0.0", "nodata" to "NODATA").forEach { (key, label) ->
                            ChoiceChip(label, selected = mode == key, onClick = {
                                Prefs.blockMode = key
                                DnsVpnService.reloadIfRunning(context)
                            }, modifier = Modifier.weight(1f))
                        }
                    }
                    Spacer(Modifier.height(6.dp))
                    LSHorizontalDivider()
                    SettingRow(
                        title = "启用缓存",
                        subtitle = "同一域名在 TTL 内复用应答，减少上游查询",
                        trailing = { LSSwitch(checked = Prefs.cacheEnabled) { Prefs.cacheEnabled = it; DnsVpnService.reloadIfRunning(context) } }
                    )
                    LSHorizontalDivider()
                    SettingRow(
                        title = "别名链拦截",
                        subtitle = "查询域名干净但 CNAME 指向广告域名时同样拦截",
                        trailing = { LSSwitch(checked = Prefs.cnameBlock) { Prefs.cnameBlock = it; DnsVpnService.reloadIfRunning(context) } }
                    )
                    LSHorizontalDivider()
                    SettingRow(
                        title = "接管公共解析器",
                        subtitle = "把写死 223.5.5.5 / 114.114.114.114 的 IPv4 查询也拉进规则（重启防护生效，仅 IPv4）",
                        trailing = { LSSwitch(checked = Prefs.dnsTakeover) { Prefs.dnsTakeover = it; DnsVpnService.restartIfRunning(context) } }
                    )
                    LSHorizontalDivider()
                    SettingRow(
                        title = "记录域名明细",
                        subtitle = "关闭后仍统计次数，但不再在查询日志里保留域名",
                        trailing = { LSSwitch(checked = Prefs.logEnabled) { Prefs.logEnabled = it } }
                    )
                    LSHorizontalDivider()
                    SettingRow(
                        title = "自动更新订阅",
                        subtitle = "每 24 小时自动拉取一次过滤规则",
                        trailing = { LSSwitch(checked = Prefs.autoUpdate) { Prefs.autoUpdate = it } }
                    )
                    LSHorizontalDivider()
                    SettingRow(
                        title = "被系统断开后自动重连",
                        subtitle = "别的 VPN 连上时自动让位，不抢它的通道；它断开后自动恢复",
                        trailing = { LSSwitch(checked = Prefs.autoReconnect) { Prefs.autoReconnect = it } }
                    )
                }
                Spacer(Modifier.height(LsSpace.groupBefore))
            }

            item {
                SectionHeader("过滤订阅", trailing = {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        NeutralPill("添加", onClick = {
                            editNew = true; editId = ""; editName = ""; editUrl = ""; editErr = null; showEdit = true
                        }, small = true)
                        GreenPill(if (subBusy || builtinBusy) "更新中…" else "更新全部", onClick = { updateAll() }, small = true)
                    }
                })
                Spacer(Modifier.height(LsSpace.groupAfter))
                LSCard {

                    val builtinOn = tick.let { Prefs.builtinEnabled }
                    val builtinCount = tick.let { Prefs.builtinCount }.takeIf { it > 0 } ?: remember { BuiltinRules.items(context).size }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(Prefs.builtinName, fontSize = 15.sp, fontWeight = FontWeight.Medium, color = c.textHeading)
                                Spacer(Modifier.width(6.dp))
                                TinyBadge("内置")
                            }
                            Text(
                                "$builtinCount 条 · 更新于 ${fmtTime(Prefs.builtinUpdatedAt)}",
                                fontSize = 12.sp, color = c.textSecondary, modifier = Modifier.padding(top = 2.dp)
                            )
                        }
                        GreenPill("更新", onClick = {
                            builtinBusy = true
                            BuiltinRules.update(context) { ok, count, changed, err ->
                                Handler(Looper.getMainLooper()).post {
                                    builtinBusy = false
                                    subsVersion++
                                    DnsVpnService.reloadIfRunning(context)
                                    toast(context, if (ok) "内置策略 ${if (changed) "已更新" else "已是最新"}（$count 条）" else "更新失败：${err ?: "网络不可用"}")
                                }
                            }
                        }, small = true)
                        Spacer(Modifier.width(8.dp))
                        LSSwitch(checked = builtinOn) {
                            Prefs.builtinEnabled = it
                            DnsVpnService.reloadIfRunning(context)
                        }
                    }
                    val subs = remember(subsVersion, tick) { Prefs.loadSubs() }
                    subs.forEach { sub ->
                        LSHorizontalDivider(Modifier.padding(vertical = 10.dp))
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                Text(sub.name, fontSize = 15.sp, fontWeight = FontWeight.Medium, color = c.textHeading, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(
                                    "${sub.count} 条 · 更新于 ${fmtTime(sub.updatedAt)}",
                                    fontSize = 12.sp, color = c.textSecondary, modifier = Modifier.padding(top = 2.dp)
                                )
                            }
                            GreenPill("更新", onClick = { updateOne(sub) }, small = true)
                            Spacer(Modifier.width(8.dp))
                            LSSwitch(checked = sub.enabled) { on ->
                                val next = Prefs.loadSubs().map { if (it.id == sub.id) it.copy(enabled = on) else it }
                                Prefs.saveSubs(next)
                                subsVersion++
                                DnsVpnService.reloadIfRunning(context)
                            }
                        }
                        Spacer(Modifier.height(6.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            Text("编辑", fontSize = 12.sp, color = c.accentText, modifier = Modifier.clickable {
                                editNew = false; editId = sub.id; editName = sub.name; editUrl = sub.url; editErr = null; showEdit = true
                            })
                            Text("删除", fontSize = 12.sp, color = c.textTertiary, modifier = Modifier.clickable {
                                Prefs.saveSubs(Prefs.loadSubs().filterNot { it.id == sub.id })
                                subsVersion++
                                DnsVpnService.reloadIfRunning(context)
                            })
                        }
                    }
                    if (subs.isEmpty()) {
                        LSHorizontalDivider(Modifier.padding(vertical = 10.dp))
                        Text("还没有自定义订阅，点「添加」粘贴规则地址即可。", fontSize = 12.sp, color = c.textSecondary)
                    }
                }
                Spacer(Modifier.height(LsSpace.groupBefore))
            }

            item {
                SectionHeader("自定义规则", trailing = {
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text("规则测试", fontSize = 12.sp, color = c.accentText, modifier = Modifier.clickable {
                            showRuleTest = true
                            ruleTestResult = null
                        })
                        Text("语法说明", fontSize = 12.sp, color = c.accentText, modifier = Modifier.clickable { showHelp = true })
                    }
                })
                Spacer(Modifier.height(LsSpace.groupAfter))
                LSCard {
                    OutlinedTextField(
                        customDraft, { customDraft = it; customMsg = "" },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 140.dp),
                        placeholder = { Text("每行一条：||ad.example.com^ 拦截\n@@||ok.example.com^ 放行") },
                        shape = RoundedCornerShape(14.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = c.accent,
                            unfocusedBorderColor = c.accent.copy(alpha = 0.35f),
                            cursorColor = c.accent
                        )
                    )
                    Spacer(Modifier.height(10.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        if (customMsg.isNotEmpty()) {
                            Text(customMsg, fontSize = 12.sp, color = c.textSecondary, modifier = Modifier.weight(1f))
                        } else Spacer(Modifier.weight(1f))
                        OutlinePill("清空", onClick = {
                            customDraft = ""; customMsg = "已清空，记得保存"
                        }, small = true)
                        Spacer(Modifier.width(8.dp))
                        GreenPill("保存并应用", onClick = {
                            Prefs.customRules = customDraft
                            DnsVpnService.reloadIfRunning(context)
                            val lint = RuleLint.check(customDraft)
                            customMsg = if (lint.fatalCount > 0) {
                                "已保存，${lint.valid} 条生效，${lint.fatalCount} 条写法不支持（第 ${lint.issues.first().line} 行：${lint.issues.first().reason}）"
                            } else "已保存并应用，${lint.valid} 条规则生效"
                        }, small = true)
                    }
                }
                Spacer(Modifier.height(LsSpace.groupBefore))
            }

            item {
                SectionHeader("按应用排除")
                Spacer(Modifier.height(LsSpace.groupAfter))
                LSCard {
                    val bypass = tick.let { Prefs.bypassPackages }
                    SettingRow(
                        title = "排除应用",
                        subtitle = if (bypass.isEmpty()) "没有被排除的应用。勾选后的应用连同 DNS 都不进 VPN" else "已排除 ${bypass.size} 个应用（改动后自动重启防护）",
                        trailing = { OutlinePill("选择", onClick = { showBypass = true }, small = true) }
                    )
                }
                Spacer(Modifier.height(LsSpace.groupBefore))
            }

            item {
                SectionHeader("查询日志", trailing = {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        NeutralPill("观察漏网", onClick = {
                            observeStartedAt = System.currentTimeMillis()
                            observeCandidates = emptyList()
                            showObserve = true
                        }, small = true)
                        NeutralPill("清空", onClick = { Stats.clearLog(); tick++ }, small = true)
                    }
                })
                Spacer(Modifier.height(LsSpace.groupAfter))
                LSCard {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        ChoiceChip("全部", selected = logFilter == 0, onClick = { logFilter = 0 }, modifier = Modifier.weight(1f))
                        ChoiceChip("拦截", selected = logFilter == 1, onClick = { logFilter = 1 }, modifier = Modifier.weight(1f))
                        ChoiceChip("放行", selected = logFilter == 2, onClick = { logFilter = 2 }, modifier = Modifier.weight(1f))
                    }
                }
                Spacer(Modifier.height(LsSpace.groupAfter))
            }

            val logs = tick.let {
                Stats.slice(80, when (logFilter) { 1 -> true; 2 -> false; else -> null })
            }
            if (logs.items.isEmpty()) {
                item {
                    LSCard { Text("还没有查询记录。开启防护后，其他应用的 DNS 查询会显示在这里。", fontSize = 13.sp, color = c.textSecondary) }
                }
            } else {
                items(logs.items.size) { idx ->
                    val e = logs.items[idx]
                    val ruleOk = remember(e.host) { RuleActions.ruleFor(e.host, true) != null }
                    Box(
                        Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .then(
                                if (ruleOk) Modifier.combinedClickable(
                                    onClick = {},
                                    onLongClick = { logActionHost = e.host }
                                ) else Modifier
                            )
                    ) {
                        LSCard(Modifier.fillMaxWidth(), padding = 10.dp, radius = 14.dp) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    e.host, fontSize = 13.sp, color = c.textPrimary,
                                    maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f)
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(Stats.formatTime(e.time), fontSize = 11.sp, color = c.textTertiary)
                                Spacer(Modifier.width(6.dp))
                                if (e.blocked) TinyBadge("拦截", color = androidx.compose.ui.graphics.Color(0xFFE5484D).copy(alpha = 0.14f), textColor = androidx.compose.ui.graphics.Color(0xFFE5484D))
                                else if (e.failed) TinyBadge("失败", color = c.neutralPillBg, textColor = c.neutralPillText)
                                else TinyBadge("放行")
                                if (e.cached) { Spacer(Modifier.width(4.dp)); TinyBadge("缓存", color = c.neutralPillBg, textColor = c.neutralPillText) }
                            }
                        }
                    }
                    Spacer(Modifier.height(6.dp))
                }
            }
    }
    if (tabMode) {
        // 底部标签页模式：与记录页等标签一致，标题在列表首项，随列表滚走
        val statusTop = WindowInsets.statusBars.asPaddingValues().calculateTopPadding()
        LazyColumn(
            Modifier.fillMaxSize(),
            state = scroll,
            contentPadding = PaddingValues(
                top = statusTop + LsSpace.statusGlass,
                start = LsSpace.page,
                end = LsSpace.page,
                bottom = LsSpace.navClearance
            )
        ) {
            item { PageHeader("本地 DNS 过滤，只拦截广告域名", insetTop = false, itemGap = LsSpace.listGap) }
            listBody()
        }
    } else {
        SubpageHeader("DNS 过滤", onBack, scroll) { top ->
            LazyColumn(
                Modifier.fillMaxSize().navigationBarsPadding(),
                state = scroll,
                contentPadding = PaddingValues(top = top, start = LsSpace.page, end = LsSpace.page, bottom = LsSpace.card)
            ) { listBody() }
        }
    }

    if (showEdit) {
        LsAlertDialog(
            onDismissRequest = { showEdit = false },
            title = { Text(if (editNew) "添加过滤订阅" else "编辑订阅", color = c.textPrimary) },
            text = {
                Column {
                    OutlinedTextField(
                        editName, { editName = it.take(60) },
                        label = { Text("名称（可留空）") }, singleLine = true,
                        modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = c.accent, unfocusedBorderColor = c.accent.copy(alpha = 0.35f), cursorColor = c.accent
                        )
                    )
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        editUrl, { editUrl = it.take(2048) },
                        label = { Text("规则地址（https://…）") }, singleLine = true,
                        modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = c.accent, unfocusedBorderColor = c.accent.copy(alpha = 0.35f), cursorColor = c.accent
                        )
                    )
                    if (editErr != null) {
                        Spacer(Modifier.height(8.dp))
                        Text(editErr!!, fontSize = 12.sp, color = androidx.compose.ui.graphics.Color(0xFFD9534F))
                    }
                }
            },
            dismissButton = { Text("取消") },
            confirmButton = { Text(if (editNew) "添加" else "保存", color = c.accentText) },
            onConfirm = {
                val url = editUrl.trim()
                val err = SubEdit.checkUrl(url)
                if (err != null) {
                    editErr = err
                } else {
                    val name = SubEdit.nameFor(editName, url)
                    if (editNew) {
                        val entry = SubEntry(id = UUID.randomUUID().toString().take(8), name = name, url = url)
                        Prefs.saveSubs(Prefs.loadSubs() + entry)
                        subsVersion++
                        DnsVpnService.reloadIfRunning(context)
                        showEdit = false
                        updateOne(entry)
                    } else {
                        val (next, urlChanged) = SubEdit.apply(Prefs.loadSubs(), editId, name, url)
                        Prefs.saveSubs(next)
                        subsVersion++
                        DnsVpnService.reloadIfRunning(context)
                        showEdit = false
                        if (urlChanged) next.firstOrNull { it.id == editId }?.let { updateOne(it) }
                    }
                }
            }
        )
    }

    if (showUpstream) {
        LsAlertDialog(
            onDismissRequest = { showUpstream = false },
            title = { Text("上游 DNS", color = c.textPrimary) },
            text = {
                Column {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        ChoiceChip("跟随系统", selected = upMode != "custom", onClick = { upMode = "system" }, modifier = Modifier.weight(1f))
                        ChoiceChip("自定义", selected = upMode == "custom", onClick = { upMode = "custom" }, modifier = Modifier.weight(1f))
                    }
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Upstreams.PRESETS.forEach { p ->
                            OutlinePill(p.label, onClick = {
                                upCustom = Upstreams.format(p.servers); upMode = "custom"; upErr = null
                            }, small = true)
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        upCustom, { upCustom = it.take(300); upErr = null },
                        enabled = upMode == "custom",
                        label = { Text("IP 地址，逗号分隔（靠前优先）") },
                        modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = c.accent, unfocusedBorderColor = c.accent.copy(alpha = 0.35f), cursorColor = c.accent
                        )
                    )
                    if (upErr != null) {
                        Spacer(Modifier.height(8.dp))
                        Text(upErr!!, fontSize = 12.sp, color = androidx.compose.ui.graphics.Color(0xFFD9534F))
                    }
                }
            },
            dismissButton = { Text("取消") },
            confirmButton = { Text("保存", color = c.accentText) },
            onConfirm = {
                if (upMode == "custom" && !Upstreams.isCompleteList(upCustom)) {
                    upErr = "请填写有效的 IP 地址，多个用逗号分隔；格式未完整时不会生效"
                } else {
                    Prefs.upstreamMode = upMode
                    Prefs.customUpstream = upCustom.trim()
                    DnsVpnService.applyUpstreamsIfRunning()
                    showUpstream = false
                }
            }
        )
    }

    if (showBypass) {
        val entries = remember(bypassApps, bypassSel) {
            BypassApps.entriesFor(bypassApps, bypassSel, context.packageName)
        }
        Dialog(onDismissRequest = { showBypass = false }) {
            LSCard(Modifier.fillMaxWidth().heightIn(max = 560.dp)) {
                Text("选择不经过 VPN 的应用", fontSize = 17.sp, fontWeight = FontWeight.Bold, color = c.textHeading)
                Spacer(Modifier.height(4.dp))
                Text("勾选的应用连 DNS 都不进 VPN，走系统原样解析。", fontSize = 12.sp, color = c.textSecondary)
                Spacer(Modifier.height(8.dp))
                LazyColumn(Modifier.weight(1f, fill = false)) {
                    items(entries.size) { i ->
                        val (pkg, label) = entries[i]
                        val checked = pkg in bypassSel
                        Row(
                            Modifier.fillMaxWidth().clickable {
                                bypassSel = if (checked) bypassSel - pkg else bypassSel + pkg
                            }.padding(vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Box(
                                Modifier.size(18.dp).background(
                                    if (checked) c.accent else c.choicePillBg, RoundedCornerShape(5.dp)
                                ), contentAlignment = Alignment.Center
                            ) {
                                if (checked) Text("✓", fontSize = 12.sp, color = androidx.compose.ui.graphics.Color.White)
                            }
                            Spacer(Modifier.width(10.dp))
                            Text(label, fontSize = 13.sp, color = c.textPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
                Spacer(Modifier.height(10.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                    Text("取消", fontSize = 14.sp, color = c.textSecondary, modifier = Modifier.clickable { showBypass = false }.padding(12.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("保存", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = c.accentText, modifier = Modifier.clickable {
                        Prefs.bypassPackages = bypassSel
                        showBypass = false
                        DnsVpnService.restartIfRunning(context)
                        toast(context, "已保存，VPN 将自动重启生效")
                    }.padding(12.dp))
                }
            }
        }
    }

    if (showRuleTest) {
        LsAlertDialog(
            onDismissRequest = { if (!ruleTestBusy) showRuleTest = false },
            title = { Text("规则测试", color = c.textPrimary) },
            text = {
                Column {
                    OutlinedTextField(
                        ruleTestHost, { ruleTestHost = it.take(253); ruleTestResult = null },
                        label = { Text("域名，例如 ad.example.com") }, singleLine = true,
                        modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = c.accent, unfocusedBorderColor = c.accent.copy(alpha = 0.35f), cursorColor = c.accent
                        )
                    )
                    Spacer(Modifier.height(10.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        ChoiceChip("A", selected = ruleTestType == 1, onClick = { ruleTestType = 1; ruleTestResult = null }, modifier = Modifier.weight(1f))
                        ChoiceChip("AAAA", selected = ruleTestType == 28, onClick = { ruleTestType = 28; ruleTestResult = null }, modifier = Modifier.weight(1f))
                        ChoiceChip("HTTPS", selected = ruleTestType == 65, onClick = { ruleTestType = 65; ruleTestResult = null }, modifier = Modifier.weight(1f))
                    }
                    Spacer(Modifier.height(10.dp))
                    Text(
                        ruleTestResult ?: "按当前启用的自定义规则、内置策略和订阅，查看 DNS 规则匹配结果（不含 SNI 增强拦截）。",
                        fontSize = 13.sp, lineHeight = 19.sp, color = c.textSecondary
                    )
                }
            },
            dismissButton = { Text("关闭", color = c.textSecondary) },
            confirmButton = { Text(if (ruleTestBusy) "测试中…" else "测试", color = c.accentText) },
            onConfirm = {
                if (!ruleTestBusy) {
                    val host = ruleTestHost.trim()
                    if (host.isEmpty()) {
                        ruleTestResult = "请输入域名。"
                    } else {
                        ruleTestBusy = true
                        ruleTestResult = null
                        val type = ruleTestType
                        scope.launch {
                            val res = withContext(Dispatchers.IO) {
                                runCatching { DnsRuleTest.test(context, host, type) }
                            }
                            ruleTestBusy = false
                            ruleTestResult = if (res.isFailure) {
                                "测试失败：${res.exceptionOrNull()?.message ?: "无法读取规则"}"
                            } else {
                                val m = res.getOrNull()
                                if (m == null) {
                                    val h = runCatching { DnsRuleTest.normalizeHost(host) }.getOrNull()
                                    if (h == null) "域名格式无效，请输入类似 ad.example.com 的域名。"
                                    else "未命中任何拦截或放行规则，按上游正常解析。"
                                } else {
                                    buildString {
                                        append(if (m.blocked) "结果：拦截" else "结果：放行")
                                        append("\n查询类型：${DnsRuleTest.typeName(m.qtype)}")
                                        append("\n来源：${m.source}")
                                        append("\n规则：${m.rule}")
                                        if (m.important) append("\n带 \$important，优先级高于普通规则。")
                                    }
                                }
                            }
                        }
                    }
                }
            }
        )
    }

    if (showHelp) {
        LsAlertDialog(
            onDismissRequest = { showHelp = false },
            title = { Text("自定义规则写法", color = c.textPrimary) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    Text(
                        "每行一条，支持：\n" +
                            "• ||example.com^ 拦截该域及其子域\n" +
                            "• @@||example.com^ 放行（同优先级下例外优先）\n" +
                            "• * 通配符，例如 ||ads*.example.com^\n" +
                            "• 也支持 hosts 行：0.0.0.0 ad.example.com\n" +
                            "• \$important 高优先级，覆盖普通规则\n" +
                            "• \$denyallow=safe.com 拦截但排除指定域\n" +
                            "• \$dnstype=A|AAAA|HTTPS 只匹配指定查询类型\n" +
                            "• \$badfilter 撤销同一订阅里相同的规则\n" +
                            "• 以 # 或 ! 开头的行是注释\n\n" +
                            "\$dnsrewrite、/regex/、## 元素规则在 DNS 层暂不支持。",
                        fontSize = 13.sp, lineHeight = 20.sp, color = c.textSecondary
                    )
                }
            },
            confirmButton = { Text("知道了", color = c.accentText) },
            onConfirm = { showHelp = false }
        )
    }

    if (showObserve) {
        val now = System.currentTimeMillis()
        val elapsed = now - observeStartedAt
        val ready = elapsed >= Observe.WINDOW_MS
        LaunchedEffect(showObserve, tick) {
            if (showObserve) {
                observeCandidates = Observe.candidates(Stats.snapshot(), observeStartedAt)
            }
        }
        LsAlertDialog(
            onDismissRequest = { showObserve = false },
            title = { Text("观察漏网域名", color = c.textPrimary) },
            text = {
                Column(Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState())) {
                    Text(
                        if (!ready) "已观察 ${Observe.spanLabel(elapsed)} / 至少 ${Observe.WINDOW_MS / 1000} 秒…\n可以去目标应用操作一下再回来，回来时按真实跨度统计。"
                        else "观察了 ${Observe.spanLabel(elapsed)}，窗口内未被拦截的域名共 ${observeCandidates.size} 个：",
                        fontSize = 13.sp, color = c.textSecondary
                    )
                    Spacer(Modifier.height(8.dp))
                    observeCandidates.forEach { cand ->
                        Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                Text(cand.host, fontSize = 13.sp, color = c.textPrimary)
                                Text("${cand.count} 次", fontSize = 11.sp, color = c.textTertiary)
                            }
                            OutlinePill("拦截", onClick = {
                                val rule = RuleActions.ruleFor(cand.host, true) ?: return@OutlinePill
                                val (next, _) = RuleActions.append(Prefs.customRules, rule)
                                Prefs.customRules = next
                                customDraft = next
                                DnsVpnService.reloadIfRunning(context)
                                toast(context, "已写入 $rule")
                            }, small = true)
                        }
                    }
                }
            },
            dismissButton = { Text("关闭") },
            confirmButton = { Text("重新观察", color = c.accentText) },
            onConfirm = {
                observeStartedAt = System.currentTimeMillis()
                observeCandidates = emptyList()
            }
        )
    }

    val actionHost = logActionHost
    if (actionHost != null) {
        val blockRule = RuleActions.ruleFor(actionHost, true)
        val allowRule = RuleActions.ruleFor(actionHost, false)
        LsAlertDialog(
            onDismissRequest = { logActionHost = null },
            title = { Text(actionHost, color = c.textPrimary, maxLines = 2, overflow = TextOverflow.Ellipsis) },
            text = {
                Text("选择下面的操作会写入自定义规则并立即生效。", fontSize = 13.sp, color = c.textSecondary)
            },
            dismissButton = { Text("放行此域名", color = c.choicePillText) },
            confirmButton = { Text("拦截此域名", color = c.accentText) },
            onDismissClick = {
                if (allowRule != null) {
                    val (next, result) = RuleActions.append(Prefs.customRules, allowRule)
                    Prefs.customRules = next
                    customDraft = next
                    DnsVpnService.reloadIfRunning(context)
                    toast(context, if (result is RuleActions.Result.Added) "已写入放行规则" else "放行规则已存在")
                }
                logActionHost = null
            },
            onConfirm = {
                if (blockRule != null) {
                    val (next, result) = RuleActions.append(Prefs.customRules, blockRule)
                    Prefs.customRules = next
                    customDraft = next
                    DnsVpnService.reloadIfRunning(context)
                    toast(context, if (result is RuleActions.Result.Duplicate) "自定义规则里已存在" else "已写入自定义规则")
                }
                logActionHost = null
            }
        )
    }
}

package com.shielddns.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.content.res.Configuration
import android.graphics.drawable.Icon
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.widget.RemoteViews
import android.os.PowerManager
import android.view.View
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramSocket
import java.net.Inet6Address
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class DnsVpnService : VpnService() {

    companion object {
        const val ACTION_STOP = "com.shielddns.android.STOP"
        const val ACTION_RELOAD = "com.shielddns.android.RELOAD"

        private const val CHANNEL_ID = "shielddns"

        private const val STATUS_CHANNEL_ID = "shielddns_status"
        private const val NOTIF_ID = 1

        private const val NOTIF_ID_OFF = 1002
        private const val VPN_ADDR = "10.111.0.2"
        private const val DNS_ADDR = "10.111.0.1"

        internal val DNS_ADDR_BYTES: ByteArray =
            DNS_ADDR.split('.').map { it.toInt().toByte() }.toByteArray()
        private const val DEFAULT_ENHANCE_PKG = "com.phoenix.read"

        private const val HEAL_AFTER_FAILS = 8

        private const val HEAL_MIN_GAP_MS = 2_000L

        @Volatile
        private var alive = false

        @Volatile
        var lastStopAt: Long = 0L

        @Volatile
        private var instance: DnsVpnService? = null

        fun isRunning(): Boolean = alive

        private val restartPending = java.util.concurrent.atomic.AtomicBoolean(false)

        fun reloadIfRunning(ctx: Context) {
            val inst = instance ?: return
            inst.main.post { inst.reloadRules() }
        }

        fun restartIfRunning(ctx: Context) {
            if (!Stats.running) return

            if (!restartPending.compareAndSet(false, true)) return
            stop(ctx, notifyOff = false)
            Handler(Looper.getMainLooper()).postDelayed({
                restartPending.set(false)

                if (Stats.running) return@postDelayed
                runCatching { ContextCompat.startForegroundService(ctx, startIntent(ctx)) }
            }, 1500)
        }

        fun applyUpstreamsIfRunning() {
            val inst = instance ?: return

            if (!Stats.running) return

            Thread({ runCatching { inst.refreshUpstreams(force = true) } }, "upstream-reload").start()
        }

        fun clearCacheIfRunning() {
            val inst = instance ?: return
            if (!Stats.running) return
            inst.main.post { inst.clearCacheOnly() }
        }

        fun startIntent(ctx: Context): Intent = Intent(ctx, DnsVpnService::class.java)

        fun stop(ctx: Context, notifyOff: Boolean = true) {

            val wasRunning = alive || Stats.running
            Stats.running = false
            Stats.vpnUp = false
            lastStopAt = System.currentTimeMillis()

            if (notifyOff && wasRunning) postOffNotice(ctx)

            val inst = instance
            if (inst != null) {
                inst.main.post {
                    inst.teardownAll()
                    inst.stopSelf()
                }

                inst.main.postDelayed({
                    if (alive) {
                        runCatching {
                            ctx.stopService(Intent(ctx, DnsVpnService::class.java))
                        }
                    }
                }, 1200)
                return
            }

            val stopped = runCatching {
                ctx.stopService(Intent(ctx, DnsVpnService::class.java))
            }.getOrDefault(false)
            if (!stopped) {
                runCatching {
                    ctx.startService(Intent(ctx, DnsVpnService::class.java).setAction(ACTION_STOP))
                }
            }
        }

        fun reload(ctx: Context) {
            runCatching {
                ctx.startService(Intent(ctx, DnsVpnService::class.java).setAction(ACTION_RELOAD))
            }
        }

        fun postOffNotice(ctx: Context, text: String = "点击重新开启 DNS 过滤") {
            ensureChannel(ctx)
            val open = PendingIntent.getActivity(
                ctx, 2, Intent(ctx, DnsEntryActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val n = NotificationCompat.Builder(ctx, STATUS_CHANNEL_ID)
                .setSmallIcon(notifSmallIcon(off = true))
                .setColor(ContextCompat.getColor(ctx, R.color.brand_red))
                .setContentTitle("羊跳跳 DNS 防护已失效")
                .setContentText(text)

                .setLargeIcon(Icon.createWithResource(ctx, R.drawable.ic_notification_off))

                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setCategory(NotificationCompat.CATEGORY_SERVICE)
                .setContentIntent(open)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .setCustomContentView(
                    shieldRemote(ctx, "羊跳跳 DNS 防护已失效", text, off = true, actionLabel = "重新开启", action = open, content = open)
                )
                .build()
            runCatching { NotificationManagerCompat.from(ctx).notify(NOTIF_ID_OFF, n) }
        }

        internal fun ensureChannel(ctx: Context) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
            val ch = NotificationChannel(CHANNEL_ID, "DNS 防护", NotificationManager.IMPORTANCE_LOW)
            ch.setShowBadge(false)
            ch.enableVibration(false)
            ch.setSound(null, null)
            val status = NotificationChannel(
                STATUS_CHANNEL_ID, "防护状态", NotificationManager.IMPORTANCE_DEFAULT
            )
            status.setShowBadge(false)
            status.enableVibration(false)
            status.setSound(null, null)
            ctx.getSystemService(NotificationManager::class.java).createNotificationChannel(ch)
            ctx.getSystemService(NotificationManager::class.java).createNotificationChannel(status)
        }

        internal fun shieldRemote(
            ctx: Context,
            title: String,
            text: String,
            off: Boolean,
            actionLabel: String?,
            action: PendingIntent?,
            content: PendingIntent?
        ): RemoteViews {
            val rv = RemoteViews(ctx.packageName, R.layout.notification_shield)
            val night = (ctx.resources.configuration.uiMode and
                Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES
            val titleColor = if (night) 0xFFFFFFFF.toInt() else 0xFF101413.toInt()
            val textColor = if (night) 0xCCFFFFFF.toInt() else 0x99101413.toInt()
            rv.setImageViewResource(R.id.notif_icon, notifSmallIcon(off))
            rv.setTextViewText(R.id.notif_title, title)
            rv.setTextColor(R.id.notif_title, titleColor)
            rv.setTextViewText(R.id.notif_text, text)
            rv.setTextColor(R.id.notif_text, textColor)
            if (action != null && actionLabel != null) {
                rv.setTextViewText(R.id.notif_action, actionLabel)
                rv.setTextColor(
                    R.id.notif_action,
                    ContextCompat.getColor(ctx, if (off) R.color.brand_red else R.color.brand_green)
                )
                rv.setOnClickPendingIntent(R.id.notif_action, action)
                rv.setViewVisibility(R.id.notif_action, View.VISIBLE)
            } else {
                rv.setViewVisibility(R.id.notif_action, View.GONE)
            }
            if (content != null) rv.setOnClickPendingIntent(R.id.notif_root, content)
            return rv
        }

        internal fun notifSmallIcon(off: Boolean): Int =
            if (off) R.drawable.ic_notification_off else R.drawable.ic_notification_on

        fun cancelOffNotice(ctx: Context) {
            runCatching { NotificationManagerCompat.from(ctx).cancel(NOTIF_ID_OFF) }
        }
    }

    private val engine = RuleEngine()

    @Volatile
    private var sniEngine: RuleEngine? = null

    private val ruleExec = Executors.newSingleThreadExecutor { r ->
        Thread(r, "rule-rebuild").apply { priority = Thread.NORM_PRIORITY }
    }

    @Volatile
    private var generation = 0

    private val tunLock = Any()

    private lateinit var pipeline: DnsPipeline
    private lateinit var resolver: Resolver
    private lateinit var tcpProxy: TcpDnsProxy
    private lateinit var relay: TcpRelay

    private val icmpLimiter = IcmpLimiter()

    private val echoLimiter = IcmpLimiter(minIntervalMs = 120L, maxFlows = 64)

    @Volatile
    private var enhanceActive = false

    @Volatile
    private var tun: ParcelFileDescriptor? = null

    @Volatile
    private var output: FileOutputStream? = null
    private var reader: Thread? = null

    private val writeQueue = ArrayBlockingQueue<ByteArray>(WRITE_QUEUE)

    @Volatile
    private var writerToken: Any? = null
    private val writerLock = Any()

    @Volatile
    private var upstreams: List<InetAddress> = emptyList()

    private val forwardFailStreak = AtomicInteger(0)

    private val lastHealAt = AtomicLong(0L)

    private val main = Handler(Looper.getMainLooper())
    private var netCallback: ConnectivityManager.NetworkCallback? = null

    override fun onCreate() {
        super.onCreate()
        Prefs.init(this)
        createChannel()
        resolver = Resolver(
            protectUdp = { socket: DatagramSocket -> protect(socket) },
            protectTcp = { socket: Socket -> protect(socket) }
        )
        tcpProxy = TcpDnsProxy(deliver = { packet -> writeOut(packet) })
        pipeline = DnsPipeline(
            engine = engine,
            forward = { raw, viaTcp ->
                val resp = if (viaTcp) resolver.queryTcp(raw, upstreams, 6000)
                else resolver.query(raw, upstreams, 4000, 53)

                if (resp != null && !DnsPackets.isUpstreamFailure(resp)) forwardFailStreak.set(0)
                resp
            },
            blockMode = { Prefs.blockMode },
            cacheEnabled = { Prefs.cacheEnabled },
            onQuery = { host, blocked, tcp, cached, rule, failed, stale ->
                Stats.onQuery(host, blocked, tcp, cached, rule, failed, stale)
            },
            onCached = { Stats.cached.incrementAndGet() },
            onMerged = { Stats.merged.incrementAndGet() },

            onBreaker = { until ->
                Stats.breakerUntil = until
                if (until != 0L) Stats.breakerTrips.incrementAndGet()
            },
            onBreakerBlocked = { Stats.breakerBlocked.incrementAndGet() },
            onQueueDrop = { Stats.queueDrop.incrementAndGet() },

            nowMs = { SystemClock.elapsedRealtime() },
            onForwardFailed = {

                Stats.upstreamFails.incrementAndGet()

                if (forwardFailStreak.incrementAndGet() >= HEAL_AFTER_FAILS) {
                    forwardFailStreak.set(0)
                    val now = SystemClock.elapsedRealtime()
                    val last = lastHealAt.get()
                    if (now - last >= HEAL_MIN_GAP_MS && lastHealAt.compareAndSet(last, now)) {
                        runCatching {
                            ruleExec.execute { runCatching { refreshUpstreams(force = true) } }
                        }
                    }
                }
            },
            deliver = { packet -> writeOut(packet) },
            sniBlocks = { host -> if (enhanceActive) sniMatchTag(host) else null },
            chainBlocks = { targets -> chainMatchTag(targets) },
            minTtl = { Prefs.dnsMinTtl },
            staleFallback = { Prefs.staleFallback },
            onStale = { Stats.staleServed.incrementAndGet() }
        )
        tcpProxy.onMessage = { msg, respond -> pipeline.onDnsMessage(msg, true, respond) }
        relay = TcpRelay(
            protect = { socket: Socket -> protect(socket) },
            deliver = { packet -> writeOut(packet) }
        )
        relay.onSni = { host, ech -> Stats.onSni(host, ech) }
        relay.onConnect = { ok -> Stats.onTcpConnect(ok) }
        relay.onRelayError = { target, reason -> Stats.onRelayError(target, reason) }
        relay.blockPolicy = { host -> shouldBlockSni(host) }
        relay.onBlock = { host -> Stats.onSniBlock(host) }
        instance = this
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                teardownAll()
                postOffNotice(this)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_RELOAD -> {
                if (tun != null) reloadRules()
                return START_NOT_STICKY
            }
        }

        if (intent == null) {
            if (tun == null) {
                Stats.running = false
                Stats.vpnUp = false
                stopSelf()
            }
            return START_NOT_STICKY
        }

        if (tun != null) {

            if (Stats.running && alive) {
                reloadRules()
                return START_NOT_STICKY
            }
            closeTun()
        }

        Stats.reset()
        Stats.running = true
        Stats.vpnUp = false
        beginForeground()
        val gen = ++generation
        ruleExec.execute { startProxy(gen) }
        return START_NOT_STICKY
    }

    private fun createChannel() = ensureChannel(this)

    private fun buildNotification(): Notification {
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, DnsEntryActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stop = PendingIntent.getService(
            this, 1, Intent(this, DnsVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val text = buildString {
            append("${Stats.networkText} · 拦截 ${Stats.blocked.get()} / 查询 ${Stats.total.get()}")
        }
        return NotificationCompat.Builder(this, CHANNEL_ID)

            .setSmallIcon(notifSmallIcon(off = false))

            .setColor(getColor(R.color.brand_green))
            .setContentTitle("羊跳跳 DNS 防护中")
            .setContentText(text)

            .setCustomContentView(
                shieldRemote(this, "羊跳跳 DNS 防护中", text, off = false, actionLabel = "暂停", action = stop, content = open)
            )
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(open)
            .addAction(0, "暂停防护", stop)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    private fun beginForeground() {
        cancelOffNotice(this)
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else 0
        ServiceCompat.startForeground(this, NOTIF_ID, buildNotification(), type)
    }

    private fun removeNotification() {
        runCatching { ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE) }
        runCatching { getSystemService(NotificationManager::class.java).cancel(NOTIF_ID) }
    }

    private var lastInteractive = true

    private val gapAwake = 5 * 60_000L

    private val gapAsleep = 10 * 60_000L

    private val notifTicker = object : Runnable {
        override fun run() {
            if (!Stats.running) return
            main.postDelayed(this, tickNotification())
        }
    }

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context?, intent: Intent?) {
            val on = intent?.action == Intent.ACTION_SCREEN_ON
            if (on == lastInteractive) return
            lastInteractive = on

            if (on) maybeAutoUpdate()
            if (!Stats.running) return

            main.removeCallbacks(notifTicker)
            main.post(notifTicker)
        }
    }

    private fun tickNotification(): Long {

        refreshUpstreams()

        DailyStats.flush(force = false)
        runCatching {
            getSystemService(NotificationManager::class.java)
                .notify(NOTIF_ID, buildNotification())
        }
        return if (lastInteractive) gapAwake else gapAsleep
    }

    private fun watchScreen() {
        if (screenOn) return
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
        }

        runCatching {
            ContextCompat.registerReceiver(this, screenReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        }.onSuccess { screenOn = true }
    }

    private fun unwatchScreen() {
        if (!screenOn) return
        runCatching { unregisterReceiver(screenReceiver) }
        screenOn = false
    }

    private var screenOn = false

    private fun startProxy(g: Int) {

        Stats.notice = ""
        reloadRulesNow()
        if (g != generation) return

        val nets = underlayNetworks()

        synchronized(upstreamLock) {
            upstreams = collectUpstreams(nets)
            lastNetSig = netSignature(nets)
            Stats.upstreamText = upstreamText()
            Stats.networkText = currentNetworkText(nets)
        }

        val pfd = establishTun()
        if (pfd == null) {
            if (g == generation) {
                Stats.lastError = "无法建立本地 VPN：系统没给授权，或上一次连接还在撤销。请等一两秒再开，仍失败就重启手机。"
                Stats.running = false
                Stats.vpnUp = false
                removeNotification()
                stopSelf()
            }
            return
        }

        if (!bindTun(g, pfd)) {
            runCatching { pfd.close() }
            return
        }
        alive = true
        startWriter()
        Stats.vpnUp = true
        Stats.listenText = when {
            enhanceActive -> "$DNS_ADDR:53（DNS）+ 白名单应用全部 TCP（SNI 增强）"

            Stats.takeoverRoutes > 0 ->
                "$DNS_ADDR:53 + ${Stats.takeoverRoutes}/${DnsTakeover.V4.size} 公共解析器（UDP + TCP，本地 VPN）"
            else -> "$DNS_ADDR:53（UDP + TCP，本地 VPN）"
        }
        Stats.running = true
        Stats.lastError = ""
        Stats.startedAt = System.currentTimeMillis()

        watchNetworks()
        watchScreen()

        reader = Thread({ readLoop(pfd) }, "dns-reader").apply {
            priority = Thread.NORM_PRIORITY + 1
            start()
        }

        main.post {
            lastInteractive = runCatching {
                getSystemService(PowerManager::class.java)?.isInteractive ?: true
            }.getOrDefault(true)
        }
        main.post(notifTicker)

        maybeAutoUpdate()
    }

    private fun bindTun(g: Int, pfd: ParcelFileDescriptor): Boolean {
        synchronized(tunLock) {
            if (g != generation) return false
            val out = runCatching { FileOutputStream(pfd.fileDescriptor) }.getOrNull() ?: return false
            tun = pfd
            output = out
            return true
        }
    }

    private fun establishTun(): ParcelFileDescriptor? {
        repeat(3) { i ->
            val enhance = Prefs.enhanceEnabled
            val builder = Builder()
                .setSession(if (enhance) "羊跳跳 DNS+SNI" else "羊跳跳 DNS")
                .setMtu(1500)
                .addAddress(VPN_ADDR, 32)
                .addDnsServer(DNS_ADDR)
                .setBlocking(true)

            enhanceActive = false

            Stats.takeoverRoutes = 0

            val bypass = Prefs.bypassPackages
            Stats.bypassConfigured = bypass.size
            Stats.bypassApplied = 0
            if (enhance) {

                val pkg = Prefs.enhancePackage.ifBlank { DEFAULT_ENHANCE_PKG }
                val added = runCatching { builder.addAllowedApplication(pkg) }.isSuccess
                if (added) {
                    builder.addRoute("0.0.0.0", 0)
                    enhanceActive = true
                } else {

                    Stats.notice = "增强模式：找不到应用 $pkg，已按普通模式启动"
                }
            }
            if (!enhanceActive) {
                builder.addRoute(DNS_ADDR, 32)

                Stats.takeoverMode = DnsTakeover.mode(Prefs.dnsTakeover, false)
                if (Prefs.dnsTakeover) {
                    for (ip in DnsTakeover.V4) {
                        val ok = runCatching { builder.addRoute(ip, 32) }.isSuccess
                        if (ok) Stats.takeoverRoutes++
                        else if (Stats.notice.isEmpty()) {
                            Stats.notice = "公共解析器 $ip 路由添加失败，该地址的查询不会被过滤"
                        }
                    }
                }

                Stats.bypassApplied = BypassApps.applyTo(builder, bypass)
            } else {

                Stats.takeoverMode = DnsTakeover.mode(Prefs.dnsTakeover, true)
            }

            val pfd = runCatching { builder.establish() }.getOrNull()
            if (pfd != null) return pfd
            if (i < 2) runCatching { Thread.sleep(400) }
        }
        return null
    }

    private fun clearCacheOnly() {
        if (::pipeline.isInitialized) pipeline.clearCache()
    }

    private fun closeTun() {

        generation++
        alive = false
        Stats.vpnUp = false

        main.removeCallbacks(notifTicker)
        unwatchScreen()
        runCatching { reader?.interrupt() }
        reader = null
        stopWriter()
        synchronized(tunLock) {
            runCatching { tun?.close() }
            tun = null
            runCatching { output?.close() }
            output = null
        }
        enhanceActive = false
        if (::relay.isInitialized) relay.clear()
        stopWatchingNetworks()
        if (::pipeline.isInitialized) {
            pipeline.clearCache()

            pipeline.resetBreakerState()
        }
    }

    private fun teardownAll() {
        Stats.running = false
        closeTun()

        DailyStats.flush()
        if (::tcpProxy.isInitialized) tcpProxy.clear()
        if (::relay.isInitialized) relay.clear()
        Stats.startedAt = 0L

        runCatching { main.removeCallbacks(notifTicker) }
        unwatchScreen()
        removeNotification()
    }

    private fun watchNetworks() {
        if (netCallback != null) return
        val cm = getSystemService(ConnectivityManager::class.java)
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                refreshUpstreams()

                maybeAutoUpdate()
            }

            override fun onLost(network: Network) {
                refreshUpstreams()
            }

            override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
                refreshUpstreams()
            }
        }
        runCatching { cm.registerNetworkCallback(req, cb) }.onSuccess { netCallback = cb }
    }

    private fun stopWatchingNetworks() {
        val cb = netCallback ?: return
        netCallback = null
        runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(cb) }
    }

    private val upstreamLock = Any()

    @Volatile
    private var lastRefreshAt = 0L

    @Volatile
    private var lastNetSig = ""

    @Volatile
    private var upstreamSource = "system"

    private fun netSignature(nets: List<Network>): String {
        if (nets.isEmpty()) return ""
        return nets.map { it.networkHandle.toString() }.sorted().joinToString(",")
    }

    private fun refreshUpstreams(force: Boolean = false) {

        synchronized(upstreamLock) {
            if (!Stats.running) return

            val nets = underlayNetworks()
            val sig = netSignature(nets)

            val now = SystemClock.elapsedRealtime()
            if (!force && sig == lastNetSig && now - lastRefreshAt < 500) return
            lastRefreshAt = now

            val fresh = collectUpstreams(nets)
            Stats.networkText = currentNetworkText(nets)
            if (fresh == upstreams && sig == lastNetSig) {
                Stats.upstreamText = upstreamText()

                return
            }
            upstreams = fresh
            lastNetSig = sig
            Stats.upstreamText = upstreamText()

            if (::pipeline.isInitialized) {
                pipeline.clearCache()
                pipeline.resetBreakerState()
            }
        }
    }

    private fun collectUpstreams(nets: List<Network>): List<InetAddress> {
        if (Prefs.upstreamMode == "custom") {
            val list = Upstreams.parseCustom(Prefs.customUpstream)

                .filter { Upstreams.isIpLiteral(it) }
                .mapNotNull { runCatching { InetAddress.getByName(it) }.getOrNull() }

                .filter { Upstreams.usableServer(it) }

                .distinct()
            if (list.isNotEmpty()) {
                upstreamSource = "custom"
                return list
            }

            upstreamSource = "system"
        } else {
            upstreamSource = "system"
        }

        val cm = getSystemService(ConnectivityManager::class.java)

        val v4 = LinkedHashSet<InetAddress>()
        val v6 = LinkedHashSet<InetAddress>()
        for (n in nets) {
            runCatching {
                val dns = cm.getLinkProperties(n)?.dnsServers ?: return@runCatching
                for (d in dns) {
                    if (!Upstreams.usableServer(d)) continue
                    if (d is Inet6Address) v6.add(d) else v4.add(d)
                }
            }
        }
        val out = LinkedHashSet<InetAddress>(v4.size + v6.size)
        out.addAll(v4)
        out.addAll(v6)
        if (out.isNotEmpty()) return out.toList()
        upstreamSource = "fallback"
        return listOf(
            runCatching { InetAddress.getByName("223.5.5.5") }.getOrThrow(),
            runCatching { InetAddress.getByName("8.8.8.8") }.getOrThrow()
        )
    }

    private fun isOwnDns(addr: InetAddress): Boolean {
        val b = addr.address
        return b.size == 4 && b[0] == 10.toByte() && b[1] == 111.toByte() &&
            b[2] == 0.toByte() && (b[3] == 1.toByte() || b[3] == 2.toByte())
    }

    private fun underlayNetworks(): List<Network> {
        val cm = getSystemService(ConnectivityManager::class.java)
        val nets = runCatching { cm.allNetworks.toList() }.getOrDefault(emptyList())
        return nets.filter { n ->
            val caps = cm.getNetworkCapabilities(n) ?: return@filter false
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        }.sortedBy { n ->
            val caps = cm.getNetworkCapabilities(n)
            when {
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> 0
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> 1
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> 2
                else -> 3
            }
        }
    }

    private fun upstreamText(): String {
        if (upstreams.isEmpty()) return "未获取"

        val head = when {
            Prefs.upstreamMode != "custom" -> "跟随系统"
            upstreamSource == "custom" -> "自定义"
            else -> "自定义地址无效，已回退系统"
        }
        return "$head · ${upstreams.size} 个（${upstreams.joinToString(", ") { it.hostAddress ?: "?" }}）"
    }

    private fun currentNetworkText(nets: List<Network>): String {
        val cm = getSystemService(ConnectivityManager::class.java)

        fun kinds(internetOnly: Boolean): List<String> = nets.mapNotNull { n ->
            val caps = cm.getNetworkCapabilities(n) ?: return@mapNotNull null
            if (internetOnly && !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                return@mapNotNull null
            }
            when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "WLAN"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "蜂窝"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "有线"
                else -> null
            }
        }
        return Upstreams.joinKinds(kinds(true).ifEmpty { kinds(false) })
    }

    @Volatile
    private var autoBusy = false

    private val autoGateAt = AtomicLong(0L)

    private fun maybeAutoUpdate() {
        val now = System.currentTimeMillis()

        val gate = autoGateAt.get()
        if (!UpdateSchedule.shouldProbe(now, gate)) return
        if (!autoGateAt.compareAndSet(gate, now + UpdateSchedule.PROBE_MS)) return

        if (autoBusy || !Prefs.autoUpdate) return

        val lastTry = maxOf(Prefs.lastUpdateAll, Prefs.lastAutoTry)
        if (!UpdateSchedule.isDue(now, lastTry)) return
        autoBusy = true

        runCatching { ruleExec.execute { autoRefreshSubs() } }
            .onFailure { autoBusy = false }
    }

    private fun autoRefreshSubs() {
        val subs = Prefs.loadSubs()
        if (subs.isEmpty()) {
            autoBusy = false
            return
        }
        SubStore.refreshAll(this, subs, { _ -> }, { changed, _, _ ->
            autoBusy = false

            Prefs.lastAutoTry = System.currentTimeMillis()

            Prefs.saveSubs(SubStore.mergeInto(Prefs.loadSubs(), subs))
            if (changed > 0) reloadRules()
        })
    }

    private fun reloadRules() {

        runCatching { ruleExec.execute { reloadRulesNow() } }
    }

    private fun reloadRulesNow() {

        val subs = Prefs.loadSubs().filter { it.enabled }

        val loaded = SubStore.loadTagged(this, subs)
        val sources = loaded.map { it.second }
        val sourceTags = loaded.map { it.first.id }
        val disabled = Prefs.builtinDisabled
        val on = Prefs.builtinEnabled
        val builtinDns = if (on) BuiltinRules.text(this, BuiltinRules.SCOPE_DNS, disabled) else ""

        val shared = engine.prepare(sources, Prefs.customRules, sourceTags)
        engine.use(shared, listOf(builtinDns))
        Stats.rules = engine.ruleCount

        if (Prefs.enhanceEnabled) {
            val builtinSni = if (on) BuiltinRules.text(this, BuiltinRules.SCOPE_SNI, disabled) else ""
            val sni = sniEngine ?: RuleEngine().also { sniEngine = it }
            sni.use(shared, listOf(builtinDns, builtinSni))
            Stats.sniRules = sni.ruleCount
        } else {
            sniEngine = null
            Stats.sniRules = 0
        }
        if (::pipeline.isInitialized) pipeline.clearCache()
    }

    private fun shouldBlockSni(host: String): Boolean = sniMatchTag(host) != null

    private fun sniMatchTag(host: String): String? {
        if (!Prefs.sniBlockEnabled) return null
        val sni = sniEngine ?: return null
        return SniRules.matchTag(sni, host, Prefs.blockLiveCdn)
    }

    private fun chainMatchTag(targets: List<String>): String? {
        if (!Prefs.cnameBlock) return null

        for (t in targets) {
            val tag = engine.check(t)
            if (tag != null) {
                Stats.cnameBlocked.incrementAndGet()
                return tag
            }
        }
        return null
    }

    private fun readLoop(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val buf = ByteArray(32767)
        while (Stats.running) {
            val n = try {
                input.read(buf)
            } catch (_: Exception) {
                break
            }

            if (n < 0) break
            if (n == 0) continue

            if (n < 20) continue

            if (((buf[0].toInt() shr 4) and 0x0F) != 4) continue

            val proto = buf[9].toInt() and 0xFF
            if (proto == 6) {
                val seg = runCatching { DnsPackets.parseTcp(buf, n) }.getOrNull()
                if (seg != null && seg.dstPort == 53) {
                    runCatching { tcpProxy.onPacket(buf, n) }
                } else if (enhanceActive) {

                    runCatching { relay.onPacket(buf, n) }
                } else if (seg != null && DnsTakeover.isRoutedV4(buf, n)) {

                    val rst = runCatching { DnsPackets.wrapTcpReset(buf, n) }.getOrNull()
                    if (rst != null) {
                        Stats.takeoverRst.incrementAndGet()
                        writeOut(rst)
                    }
                }
            } else if (proto == 17) {
                val port = DnsPackets.udpDstPort(buf, n)
                if (port == 53) {
                    runCatching { pipeline.onPacket(buf, n) }
                } else if (enhanceActive && port == 443) {

                    val srcKey = DnsPackets.udpSrcKey(buf, n)
                    if (icmpLimiter.allow(srcKey)) {
                        runCatching { DnsPackets.wrapIcmpPortUnreachable(buf, n) }.getOrNull()
                            ?.let { writeOut(it) }
                    }
                } else if (!enhanceActive && port > 0 && DnsTakeover.isRoutedV4(buf, n)) {

                    val srcKey = DnsPackets.udpSrcKey(buf, n)
                    if (icmpLimiter.allow(srcKey)) {
                        val icmp = runCatching { DnsPackets.wrapIcmpPortUnreachable(buf, n) }.getOrNull()
                        if (icmp != null) {
                            Stats.takeoverIcmp.incrementAndGet()
                            writeOut(icmp)
                        }
                    }
                }
            } else if (proto == 1) {

                if (!enhanceActive && DnsTakeover.isEchoTarget(buf, n, DNS_ADDR_BYTES)) {
                    val reply = runCatching { DnsPackets.wrapIcmpEchoReply(buf, n) }.getOrNull()

                    if (reply != null && echoLimiter.allow(DnsPackets.icmpSrcKey(buf, n))) {
                        Stats.takeoverEcho.incrementAndGet()
                        writeOut(reply)
                    }
                }
            }
        }
        runCatching { input.close() }
    }

    private fun startWriter() {
        synchronized(writerLock) {
            if (writerToken != null) return
            writeQueue.clear()
            val token = Any()
            writerToken = token
            val t = Thread({
                while (writerToken === token) {
                    val pkt = try {
                        writeQueue.poll(200L, TimeUnit.MILLISECONDS)
                    } catch (_: InterruptedException) {
                        break
                    } ?: continue
                    val out = output ?: continue
                    runCatching { out.write(pkt) }
                }
            }, "dns-writer")
            t.priority = Thread.NORM_PRIORITY + 1
            t.isDaemon = true
            t.start()
        }
    }

    private fun stopWriter() {
        synchronized(writerLock) {
            writerToken = null
            writeQueue.clear()
        }
    }

    private fun writeOut(packet: ByteArray) {
        if (writerToken != null) {
            if (!writeQueue.offer(packet)) Stats.txDrop.incrementAndGet()
            return
        }

        if (!alive) return
        val out = output ?: return
        runCatching { out.write(packet) }
    }

    override fun onRevoke() {
        teardownAll()
        postOffNotice(this, "VPN 权限被系统收回，点击重新开启")
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        teardownAll()
        if (instance === this) instance = null
        if (::pipeline.isInitialized) pipeline.shutdown()

        ruleExec.shutdownNow()
        super.onDestroy()
    }
}

private const val WRITE_QUEUE = 512

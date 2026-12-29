package top.app.market.data.hardening

import top.app.market.domain.hardening.HardeningCategory
import top.app.market.domain.hardening.HardeningKey
import top.app.market.domain.hardening.HardeningMethod
import top.app.market.domain.hardening.HardeningQuery
import top.app.market.domain.hardening.HardeningRecord
import top.app.market.domain.hardening.HardeningScanPriority
import top.app.market.domain.hardening.HardeningStatus
import top.app.market.domain.hardening.HardeningVerdict
import top.app.market.domain.model.download.DownloadMeta
import top.app.market.domain.model.market.AppCategory
import top.app.market.domain.model.market.AppSource
import top.app.market.domain.model.market.CategoryOption
import top.app.market.domain.model.market.HistoricalVersion
import top.app.market.domain.model.market.SearchPage
import top.app.market.domain.model.installed.InstalledPackage
import top.app.market.domain.repository.InstalledPackagesRepository
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** 仓库/数据库/队列单测：唯一索引、跳过、优先级与并发峰值、默认全关、导入合并、历史版本、任务恢复。 */
class HardeningRepositoryTest {

    private class FakeRemoteScanner : HardeningRemoteScanner {
        val scannedPackages = CopyOnWriteArrayList<String>()
        val current = AtomicInteger(0)
        val peak = AtomicInteger(0)
        var delayMs: Long = 0
        var failure: HardeningScanException? = null
        var blocker: CompletableDeferred<Unit>? = null
        var vendorFor: (DownloadMeta) -> String = { "360企业版" }

        override suspend fun scan(meta: DownloadMeta): RemoteHardeningScan {
            val running = current.incrementAndGet()
            peak.updateAndGet { maxOf(it, running) }
            try {
                scannedPackages += meta.packageName
                blocker?.takeIf { meta.packageName == "com.example.blocker" }?.await()
                if (delayMs > 0) delay(delayMs)
                failure?.let { throw it }
                return RemoteHardeningScan(
                    HardeningVerdict(
                        status = HardeningStatus.PROTECTED,
                        vendor = vendorFor(meta),
                        evidence = listOf("libjiagu_vip_a64.so"),
                        fakeCheckDone = true,
                    ),
                    apkSize = meta.size,
                )
            } finally {
                current.decrementAndGet()
            }
        }
    }

    private class Fixture(
        val store: HardeningDatabaseStore = inMemoryHardeningStore(),
        val preferences: FakePreferencesDataSource = FakePreferencesDataSource(),
        val market: FakeMarketSourceRepository = FakeMarketSourceRepository(),
        val scanner: FakeRemoteScanner = FakeRemoteScanner(),
        val installed: List<InstalledPackage> = emptyList(),
        val localVerdict: HardeningVerdict? = null,
        config: HardeningRepositoryImpl.Config = HardeningRepositoryImpl.Config(
            schedulerPollMs = 30,
            retryBaseDelayMs = 30,
        ),
    ) {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        var wifi = true
        val repository = HardeningRepositoryImpl(
            preferences = preferences,
            store = store,
            marketSource = market,
            wandoujia = FakeWandoujiaRepository(),
            installedPackages = InstalledPackagesRepository { installed },
            remoteScanner = scanner,
            localScanner = object : HardeningLocalScanner {
                override suspend fun scanFile(path: String): HardeningVerdict? = localVerdict
            },
            savedScanner = object : SavedPackageHardeningScanner {
                override suspend fun scanSaved(): List<HardeningRecord> = emptyList()
            },
            networkState = object : HardeningNetworkState {
                override fun isWifi(): Boolean = wifi
            },
            scope = scope,
            config = config,
        )

        fun close() = scope.cancel()
    }

    // ---- 数据库 ----

    @Test
    fun databaseUniqueKeyAndPagination() {
        val store = inMemoryHardeningStore()
        fun record(
            channel: AppSource?,
            pkg: String,
            version: Long,
            vendor: String?,
            scannedAt: Long,
        ) = HardeningRecord(
            packageName = pkg,
            versionCode = version,
            status = if (vendor != null) HardeningStatus.PROTECTED else HardeningStatus.NONE_DETECTED,
            vendor = vendor,
            evidence = listOf("libx.so", "note"),
            method = HardeningMethod.REMOTE_RANGE,
            source = channel,
            appName = "应用-$pkg",
            scannedAt = scannedAt,
        )
        store.upsertRecord(record(AppSource.XIAOMI, "com.a", 1, "360企业版", 100), now = 100)
        // 同键 upsert 只更新不新增
        store.upsertRecord(record(AppSource.XIAOMI, "com.a", 1, "腾讯御安全", 200), now = 200)
        // 不同渠道/版本各一条
        store.upsertRecord(record(AppSource.VIVO, "com.a", 1, "360企业版", 300), now = 300)
        store.upsertRecord(record(AppSource.XIAOMI, "com.a", 2, "360企业版", 400), now = 400)
        store.upsertRecord(record(AppSource.XIAOMI, "com.b", 1, null, 500), now = 500)

        assertEquals(4L, store.countRecords())
        val updated = store.recordByKey(HardeningKey("xiaomi", "com.a", 1))
        assertEquals("腾讯御安全", updated?.vendor)
        assertEquals(listOf("libx.so", "note"), updated?.evidence)

        // 分页 + 状态过滤（默认只看已加固）
        val page1 = store.queryRecords(HardeningQuery(limit = 2, offset = 0))
        val page2 = store.queryRecords(HardeningQuery(limit = 2, offset = 2))
        assertEquals(2, page1.size)
        assertEquals(1, page2.size)
        assertTrue((page1 + page2).all { it.status == HardeningStatus.PROTECTED })
        // LIKE 搜索 + 厂商过滤
        assertEquals(
            2,
            store.queryRecords(HardeningQuery(vendor = "360企业版")).size,
        )
        assertEquals(
            1,
            store.queryRecords(
                HardeningQuery(
                    statuses = setOf(HardeningStatus.NONE_DETECTED),
                    keyword = "com.b",
                ),
            ).size,
        )
        // 统计/厂商计数
        val stats = store.stats()
        assertEquals(4L, stats.identified)
        assertEquals(3L, stats.protectedCount)
        assertEquals(2L, stats.vendorCount)
        assertEquals("360企业版" to 2L, store.vendorCounts().first())

        // 清空级联删证据
        store.clearAll()
        assertEquals(0L, store.countRecords())
        assertNull(store.recordByKey(HardeningKey("xiaomi", "com.a", 1)))
    }

    @Test
    fun scanTaskUpsertKeepsHighestPriorityAndFifoOrder() {
        val store = inMemoryHardeningStore()
        val now = 1_000L
        store.upsertTask(HardeningKey("xiaomi", "com.low", 1), "APP", 20, "APP", "{}", false, now)
        store.upsertTask(HardeningKey("xiaomi", "com.high", 1), "APP", 100, "APP", "{}", true, now + 1)
        store.upsertTask(HardeningKey("xiaomi", "com.mid", 1), "APP", 60, "APP", "{}", false, now + 2)
        // 同键低优先级重复入队不降级
        store.upsertTask(HardeningKey("xiaomi", "com.high", 1), "APP", 20, "APP", "{}", false, now + 3)
        val candidates = store.pendingCandidates(now + 10, 10)
        assertEquals(
            listOf("com.high", "com.mid", "com.low"),
            candidates.map { it.package_name },
        )
        // running 回收
        assertTrue(store.markTaskRunning(candidates[0].id, now + 10))
        store.recoverRunningTasks(now + 20)
        assertEquals("pending", store.taskByKey(HardeningKey("xiaomi", "com.high", 1))?.state)
    }

    // ---- 设置/自动扫描 ----

    @Test
    fun channelsDefaultOffAndManualBypasses() = runBlocking {
        val fixture = Fixture()
        try {
            val repo = fixture.repository
            // 默认全关：启动自动扫描零请求、ensure 不扫
            repo.startAutoScan()
            repo.ensureScanned(listOf(testApp()))
            delay(300)
            assertEquals(0, fixture.market.categoryAppsCalls)
            assertEquals(0, fixture.scanner.scannedPackages.size)
            assertTrue(repo.settings.value.enabledChannels.isEmpty())

            // 手动立即识别不受渠道开关限制
            repo.scanNow(testApp())
            waitUntil { repo.recordFor(AppSource.XIAOMI, "com.example.app", 100) != null }
            assertEquals(
                HardeningStatus.PROTECTED,
                repo.recordFor(AppSource.XIAOMI, "com.example.app", 100)?.status,
            )
        } finally {
            fixture.close()
        }
    }

    @Test
    fun settingsPersistAcrossInstances() = runBlocking {
        val preferences = FakePreferencesDataSource()
        val first = Fixture(preferences = preferences)
        try {
            first.repository.setChannelEnabled(AppSource.XIAOMI, true)
            first.repository.setPriority(HardeningScanPriority.GAME_FIRST)
            first.repository.setThreadCount(99) // 钳制到 16
            first.repository.setWifiOnly(true)
            assertEquals(16, first.repository.settings.value.threadCount)
        } finally {
            first.close()
        }
        val second = Fixture(preferences = preferences)
        try {
            waitUntil { second.repository.settings.value.enabledChannels.isNotEmpty() }
            val settings = second.repository.settings.value
            assertEquals(setOf(AppSource.XIAOMI), settings.enabledChannels)
            assertEquals(HardeningScanPriority.GAME_FIRST, settings.priority)
            assertEquals(16, settings.threadCount)
            assertTrue(settings.wifiOnly)
        } finally {
            second.close()
        }
    }

    @Test
    fun remoteScanSplitsHashByLengthIntoMd5AndSha256() = runBlocking {
        val fixture = Fixture()
        try {
            fixture.market.metaHashByPackage = mapOf(
                "com.example.md5" to "D41D8CD98F00B204E9800998ECF8427E",
                "com.example.sha" to "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            )
            fixture.repository.scanNow(testApp("com.example.md5"))
            fixture.repository.scanNow(testApp("com.example.sha"))
            waitUntil {
                fixture.repository.recordFor(AppSource.XIAOMI, "com.example.md5", 100) != null &&
                    fixture.repository.recordFor(AppSource.XIAOMI, "com.example.sha", 100) != null
            }
            assertEquals(
                "d41d8cd98f00b204e9800998ecf8427e",
                fixture.repository.recordFor(AppSource.XIAOMI, "com.example.md5", 100)?.apkMd5,
            )
            assertNull(fixture.repository.recordFor(AppSource.XIAOMI, "com.example.sha", 100)?.apkMd5)
            assertEquals(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                fixture.repository.recordFor(AppSource.XIAOMI, "com.example.sha", 100)?.apkSha256,
            )
            assertNull(fixture.repository.recordFor(AppSource.XIAOMI, "com.example.md5", 100)?.apkSha256)
        } finally {
            fixture.close()
        }
    }

    @Test
    fun jsonDualHashRoundTripAndInvalidDropped() {
        val record = HardeningRecord(
            packageName = "com.example.app", versionCode = 100,
            status = HardeningStatus.PROTECTED, vendor = "梆梆加固",
            method = HardeningMethod.REMOTE_RANGE, source = AppSource.OPPO,
            scannedAt = 1000, apkMd5 = "d41d8cd98f00b204e9800998ecf8427e",
            apkSha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        val decoded = HardeningJson.decodeImport(
            HardeningJson.encodeExport(listOf(record), exportedAt = 2000),
        ).single()
        assertEquals("d41d8cd98f00b204e9800998ecf8427e", decoded.apkMd5)
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            decoded.apkSha256,
        )
        val legacy = """
            {"format":"appmarket-hardening","version":1,"exportedAt":1,"ruleVersion":1,
             "records":[{"source":"oppo","packageName":"com.example.app","versionCode":100,
              "status":"PROTECTED","vendor":"梆梆加固","method":"REMOTE_RANGE",
              "apkSha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
              "apkMd5":"not-a-md5","scannedAt":1000,"fakeCheckDone":true}]}
        """.trimIndent()
        val legacyDecoded = HardeningJson.decodeImport(legacy).single()
        assertNull(legacyDecoded.apkMd5) // 非 32 位丢弃
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            legacyDecoded.apkSha256,
        )
    }

    @Test
    fun pausedStopsDispatchManualBypassesAndPersists() = runBlocking {
        val preferences = FakePreferencesDataSource()
        val fixture = Fixture(preferences = preferences)
        try {
            val repo = fixture.repository
            repo.setChannelEnabled(AppSource.XIAOMI, true)
            repo.setPaused(true)
            // 暂停时自动任务可入队但不执行
            repo.ensureScanned(listOf(testApp("com.example.paused")))
            delay(400)
            assertEquals(0, fixture.scanner.scannedPackages.size)
            // 手动立即识别不受暂停影响
            repo.scanNow(testApp("com.example.manual"))
            waitUntil { "com.example.manual" in fixture.scanner.scannedPackages }
            assertTrue("com.example.paused" !in fixture.scanner.scannedPackages)
            // 恢复后队列继续
            repo.setPaused(false)
            waitUntil { "com.example.paused" in fixture.scanner.scannedPackages }
            repo.setPaused(true)
        } finally {
            fixture.close()
        }
        // 暂停状态持久化：新实例读回仍暂停
        val second = Fixture(preferences = preferences)
        try {
            waitUntil { second.repository.settings.value.paused }
            assertTrue(second.repository.settings.value.paused)
        } finally {
            second.close()
        }
    }

    @Test
    fun autoScanEnumeratesAllXiaomiSubCategoriesWithDedupe() = runBlocking {
        val fixture = Fixture()
        try {
            fixture.market.categoryItems = mapOf(
                (AppSource.XIAOMI to AppCategory.APPS) to
                    listOf(testApp("com.example.autoapp")),
                (AppSource.XIAOMI to AppCategory.GAMES) to
                    listOf(testApp("com.example.autogame")),
            )
            fixture.repository.setChannelEnabled(AppSource.XIAOMI, true)
            fixture.repository.startAutoScan()
            fixture.repository.startAutoScan() // 重复调用只生效一次
            waitUntil { fixture.scanner.scannedPackages.size == 2 }
            // 小米全部子分类逐个枚举（7 应用 + 11 游戏），同应用跨分类去重只扫一次
            waitUntil { fixture.market.categoryAppsCalls == 18 }
            assertEquals(18, fixture.market.categoryAppsCalls)
            assertEquals(
                setOf("com.example.autoapp", "com.example.autogame"),
                fixture.scanner.scannedPackages.toSet(),
            )
        } finally {
            fixture.close()
        }
    }

    @Test
    fun autoScanResolvesUnknownVersionCodeFromMeta() = runBlocking {
        // 小米分类列表 versionCode 恒为 0：不能丢弃，执行时用 downloadMeta 解析真实版本落库
        val fixture = Fixture()
        try {
            fixture.market.categoryItems = mapOf(
                (AppSource.XIAOMI to AppCategory.APPS) to
                    listOf(testApp("com.example.unknownver", versionCode = 0L)),
                (AppSource.XIAOMI to AppCategory.GAMES) to emptyList(),
            )
            fixture.market.metaVersionByPackage = mapOf("com.example.unknownver" to 777L)
            fixture.repository.setChannelEnabled(AppSource.XIAOMI, true)
            fixture.repository.startAutoScan()
            waitUntil {
                fixture.store.recordByKey(
                    HardeningKey("xiaomi", "com.example.unknownver", 777L),
                ) != null
            }
            val record = fixture.store.recordByKey(
                HardeningKey("xiaomi", "com.example.unknownver", 777L),
            )
            assertEquals(HardeningStatus.PROTECTED, record?.status)
            assertEquals("360企业版", record?.vendor)
            // 列表项 versionCode=0 时标签也能命中
            assertEquals(
                777L,
                fixture.repository.recordFor(AppSource.XIAOMI, "com.example.unknownver", 0L)
                    ?.versionCode,
            )
            assertEquals(
                777L,
                fixture.repository.records.value[
                    HardeningKey("xiaomi", "com.example.unknownver", 0L)
                ]?.versionCode,
            )
        } finally {
            fixture.close()
        }
    }

    // ---- 跳过/负缓存/换包 ----

    @Test
    fun determinateRecordSkipsAndSizeChangeRescans() = runBlocking {
        val fixture = Fixture()
        try {
            val repo = fixture.repository
            repo.setChannelEnabled(AppSource.XIAOMI, true)
            repo.ensureScanned(listOf(testApp(apkSize = 100)))
            waitUntil { fixture.scanner.scannedPackages.size == 1 }
            // 已有确定记录跳过
            repo.ensureScanned(listOf(testApp(apkSize = 100)))
            delay(300)
            assertEquals(1, fixture.scanner.scannedPackages.size)
            // apkSize 变化视为换包重扫，证据保留旧大小备注
            repo.ensureScanned(listOf(testApp(apkSize = 200)))
            waitUntil { fixture.scanner.scannedPackages.size == 2 }
            waitUntil {
                repo.recordFor(AppSource.XIAOMI, "com.example.app", 100)
                    ?.evidence?.any { it.startsWith("apk-size-changed:100->200") } == true
            }
        } finally {
            fixture.close()
        }
    }

    @Test
    fun unknownNegativeCacheAndManualBypass() = runBlocking {
        val fixture = Fixture()
        try {
            val repo = fixture.repository
            fixture.scanner.failure = HardeningScanException(
                HardeningFailureKind.RANGE_REJECTED,
                "源站忽略 Range 返回 200",
            )
            repo.setChannelEnabled(AppSource.XIAOMI, true)
            repo.ensureScanned(listOf(testApp()))
            waitUntil {
                repo.recordFor(AppSource.XIAOMI, "com.example.app", 100)?.status ==
                    HardeningStatus.UNKNOWN
            }
            // 负缓存 TTL 内 ensure 不重扫
            repo.ensureScanned(listOf(testApp()))
            delay(300)
            assertEquals(1, fixture.scanner.scannedPackages.size)
            // 手动绕过负缓存
            fixture.scanner.failure = null
            repo.scanNow(testApp())
            waitUntil {
                repo.recordFor(AppSource.XIAOMI, "com.example.app", 100)?.status ==
                    HardeningStatus.PROTECTED
            }
            assertEquals(2, fixture.scanner.scannedPackages.size)
        } finally {
            fixture.close()
        }
    }

    // ---- 队列优先级/并发 ----

    @Test
    fun queuePriorityManualThenPreferredCategory() = runBlocking {
        val fixture = Fixture()
        try {
            val repo = fixture.repository
            repo.setChannelEnabled(AppSource.XIAOMI, true)
            repo.setThreadCount(1)
            // 阻塞任务占住唯一线程，后续任务在队列里排优先级
            val blocker = CompletableDeferred<Unit>()
            fixture.scanner.blocker = blocker
            repo.scanNow(testApp("com.example.blocker"))
            waitUntil { fixture.scanner.scannedPackages.contains("com.example.blocker") }
            repo.ensureScanned(listOf(testApp("com.example.game")), HardeningCategory.GAME)
            repo.ensureScanned(listOf(testApp("com.example.app2")), HardeningCategory.APP)
            repo.scanNow(testApp("com.example.manual"))
            delay(200) // 等入队完成
            blocker.complete(Unit)
            waitUntil { fixture.scanner.scannedPackages.size == 4 }
            assertEquals(
                listOf(
                    "com.example.blocker",
                    "com.example.manual", // 手动最高
                    "com.example.app2", // 应用优先（默认）
                    "com.example.game",
                ),
                fixture.scanner.scannedPackages.toList(),
            )
        } finally {
            fixture.close()
        }
    }

    @Test
    fun threadCountCapsConcurrencyPeak() = runBlocking {
        val fixture = Fixture()
        try {
            val repo = fixture.repository
            repo.setThreadCount(2)
            fixture.scanner.delayMs = 100
            repeat(6) { index -> repo.scanNow(testApp("com.example.p$index")) }
            waitUntil { repo.queueState.value.doneThisSession == 6 }
            assertEquals(2, fixture.scanner.peak.get())
        } finally {
            fixture.close()
        }
    }

    @Test
    fun circuitBreakerPausesChannelAutoButNotManual() = runBlocking {
        val fixture = Fixture(
            config = HardeningRepositoryImpl.Config(
                schedulerPollMs = 30,
                retryBaseDelayMs = 30,
                maxAttempts = 1,
                circuitFailureThreshold = 2,
                circuitBasePauseMs = 60_000,
            ),
        )
        try {
            val repo = fixture.repository
            repo.setChannelEnabled(AppSource.XIAOMI, true)
            fixture.scanner.failure = HardeningScanException(
                HardeningFailureKind.NETWORK,
                "网络失败",
            )
            repo.scanNow(testApp("com.example.f1"))
            repo.scanNow(testApp("com.example.f2"))
            waitUntil { repo.queueState.value.failedThisSession == 2 }
            // 熔断后自动任务暂停
            fixture.scanner.failure = null
            repo.ensureScanned(listOf(testApp("com.example.auto")))
            delay(400)
            assertTrue("com.example.auto" !in fixture.scanner.scannedPackages)
            // 手动不受熔断限制
            repo.scanNow(testApp("com.example.manual2"))
            waitUntil { "com.example.manual2" in fixture.scanner.scannedPackages }
        } finally {
            fixture.close()
        }
    }

    @Test
    fun autoScanOppoPaginatesAllCategoriesUntilHasMoreFalse() = runBlocking {
        val fixture = Fixture()
        try {
            fixture.market.categoryOptionsItems = mapOf(
                (AppSource.OPPO to AppCategory.APPS) to
                    listOf(CategoryOption("tools", "工具"), CategoryOption("social", "社交")),
                (AppSource.OPPO to AppCategory.GAMES) to
                    listOf(CategoryOption("game", "游戏")),
            )
            fixture.market.categoryPageHandler = { _, category, _, _, _, optionId, page ->
                when {
                    category == AppCategory.APPS && optionId == "tools" && page == 0 ->
                        SearchPage(
                            listOf(
                                testApp("com.example.oppo1", source = AppSource.OPPO),
                                testApp("com.example.shared", source = AppSource.OPPO),
                            ),
                            hasMore = true,
                        )
                    category == AppCategory.APPS && optionId == "tools" && page == 1 ->
                        SearchPage(
                            listOf(testApp("com.example.oppo2", source = AppSource.OPPO)),
                            hasMore = false,
                        )
                    category == AppCategory.APPS && optionId == "social" && page == 0 ->
                        SearchPage(
                            listOf(
                                // 跨分类重复 + 串渠道条目都应被过滤/去重
                                testApp("com.example.shared", source = AppSource.OPPO),
                                testApp("com.example.other", source = AppSource.XIAOMI),
                                testApp("com.example.oppo3", source = AppSource.OPPO),
                            ),
                            hasMore = false,
                        )
                    category == AppCategory.GAMES && page == 0 ->
                        SearchPage(
                            listOf(testApp("com.example.oppogame", source = AppSource.OPPO)),
                            hasMore = true,
                        )
                    category == AppCategory.GAMES && page == 1 ->
                        // 重复页（源站忽略 page）应停止，不再请求 page 2
                        SearchPage(
                            listOf(testApp("com.example.oppogame", source = AppSource.OPPO)),
                            hasMore = true,
                        )
                    else -> SearchPage(emptyList(), false)
                }
            }
            fixture.repository.setChannelEnabled(AppSource.OPPO, true)
            fixture.repository.startAutoScan()
            waitUntil { fixture.scanner.scannedPackages.size == 5 }
            // tools 2 页 + social 1 页 + game 2 页（重复页停）
            waitUntil { fixture.market.categoryAppsCalls == 5 }
            assertEquals(
                setOf(
                    "com.example.oppo1", "com.example.shared", "com.example.oppo2",
                    "com.example.oppo3", "com.example.oppogame",
                ),
                fixture.scanner.scannedPackages.toSet(),
            )
        } finally {
            fixture.close()
        }
    }

    @Test
    fun autoScanSearchOnlyChannelEnumeratesKeywordsWithDedupe() = runBlocking {
        val fixture = Fixture()
        try {
            fixture.market.searchHandler = { source, keyword, page ->
                when {
                    keyword == "工具" && page == 0 -> SearchPage(
                        listOf(testApp("com.example.vivo1", source = AppSource.VIVO)),
                        hasMore = true,
                    )
                    keyword == "工具" && page == 1 -> SearchPage(
                        listOf(testApp("com.example.vivo2", source = AppSource.VIVO)),
                        hasMore = false,
                    )
                    keyword == "影音" && page == 0 -> SearchPage(
                        listOf(
                            testApp("com.example.vivo1", source = AppSource.VIVO),
                            testApp("com.example.notvivo", source = AppSource.XIAOMI),
                        ),
                        hasMore = false,
                    )
                    keyword == "游戏" && page == 0 -> SearchPage(
                        listOf(testApp("com.example.vivogame", source = AppSource.VIVO)),
                        hasMore = false,
                    )
                    else -> SearchPage(emptyList(), false)
                }
            }
            fixture.repository.setChannelEnabled(AppSource.VIVO, true)
            fixture.repository.startAutoScan()
            waitUntil { fixture.scanner.scannedPackages.size == 3 }
            assertEquals(
                setOf("com.example.vivo1", "com.example.vivo2", "com.example.vivogame"),
                fixture.scanner.scannedPackages.toSet(),
            )
            assertEquals(0, fixture.market.categoryAppsCalls)
        } finally {
            fixture.close()
        }
    }

    @Test
    fun scanInstalledStoresNameAndIconAndBackfillsOldRecord() = runBlocking {
        val store = inMemoryHardeningStore()
        // 旧记录：本地已加固但 name/icon 为空（611 条旧记录的形态）
        store.upsertRecord(
            HardeningRecord(
                packageName = "com.example.local",
                versionCode = 42,
                status = HardeningStatus.PROTECTED,
                vendor = "360企业版",
                evidence = listOf("libjiagu_vip_a64.so"),
                method = HardeningMethod.LOCAL,
                source = null,
                appName = "",
                icon = "",
                scannedAt = 1000,
            ),
            now = 1000,
        )
        val fixture = Fixture(
            store = store,
            installed = listOf(
                InstalledPackage(
                    packageName = "com.example.local",
                    versionCode = 42,
                    isSystemApp = false,
                    versionName = "4.2",
                    baseApkPath = "/data/app/com.example.local/base.apk",
                    displayName = "本地应用",
                ),
            ),
            localVerdict = HardeningVerdict(
                status = HardeningStatus.PROTECTED,
                vendor = "360企业版",
                evidence = listOf("libjiagu_vip_a64.so"),
                fakeCheckDone = true,
            ),
        )
        try {
            val produced = fixture.repository.scanInstalledAndSaved()
            assertEquals(1, produced)
            val record = store.recordByKey(HardeningKey("", "com.example.local", 42))
            assertEquals("本地应用", record?.appName)
            assertEquals("android-app-icon://com.example.local", record?.icon)
            assertEquals(HardeningStatus.PROTECTED, record?.status)
        } finally {
            fixture.close()
        }
    }

    // ---- 历史版本/恢复 ----

    @Test
    fun historicalVersionsDoNotOverwriteEachOther() = runBlocking {
        val fixture = Fixture()
        try {
            fixture.scanner.vendorFor = { meta -> "厂商v${meta.versionCode}" }
            fun version(code: Long) = HistoricalVersion(
                appId = 1L,
                packageName = "com.example.hist",
                displayName = "历史应用",
                icon = "",
                versionId = code,
                versionName = "1.$code",
                versionCode = code,
                minSdkVersion = 24,
                downloadUrl = "https://example.com/hist-$code.apk",
                size = 1000L,
                createdAt = 0L,
                updatedAt = 0L,
            )
            fixture.repository.scanHistoricalNow(version(1))
            fixture.repository.scanHistoricalNow(version(2))
            waitUntil {
                fixture.repository.recordFor(AppSource.WANDOUJIA, "com.example.hist", 1) != null &&
                    fixture.repository.recordFor(AppSource.WANDOUJIA, "com.example.hist", 2) != null
            }
            assertEquals(
                "厂商v1",
                fixture.repository.recordFor(AppSource.WANDOUJIA, "com.example.hist", 1)?.vendor,
            )
            assertEquals(
                "厂商v2",
                fixture.repository.recordFor(AppSource.WANDOUJIA, "com.example.hist", 2)?.vendor,
            )
            assertEquals(2L, fixture.repository.recordCount.value)
        } finally {
            fixture.close()
        }
    }

    @Test
    fun runningTaskRecoveredOnRestart() = runBlocking {
        val store = inMemoryHardeningStore()
        val app = testApp("com.example.recovered")
        val key = HardeningKey("xiaomi", app.packageName, app.versionCode)
        val now = System.currentTimeMillis()
        store.upsertTask(
            key, "APP", 60, "APP",
            HardeningTaskPayload.encodeApp(app),
            manual = false,
            now = now,
        )
        val task = assertNotNull(store.taskByKey(key))
        assertTrue(store.markTaskRunning(task.id, now))
        // 模拟进程重启：新仓库实例回收 running 并继续执行
        val fixture = Fixture(store = store)
        try {
            waitUntil {
                fixture.repository.recordFor(AppSource.XIAOMI, app.packageName, 100) != null
            }
            assertEquals("done", store.taskByKey(key)?.state)
        } finally {
            fixture.close()
        }
    }

    // ---- 导入导出 ----

    @Test
    fun importPreviewMergeAndMethodCap() = runBlocking {
        val store = inMemoryHardeningStore()
        // 已有本地实扫记录
        store.upsertRecord(
            HardeningRecord(
                packageName = "com.example.bank",
                versionCode = 10,
                status = HardeningStatus.PROTECTED,
                vendor = "360企业版",
                evidence = listOf("libjiagu_vip_a64.so"),
                method = HardeningMethod.LOCAL,
                source = AppSource.XIAOMI,
                appName = "银行",
                scannedAt = 1000,
            ),
            now = 1000,
        )
        val fixture = Fixture(store = store)
        try {
            val repo = fixture.repository
            val importJson = """
                {
                  "format": "appmarket-hardening", "version": 1,
                  "exportedAt": 2000, "ruleVersion": 1,
                  "records": [
                    {"source":"xiaomi","packageName":"com.example.bank","versionCode":10,
                     "versionName":"1.0","apkSize":123,"status":"PROTECTED","vendor":"腾讯御安全",
                     "evidence":["libshell.so"],"method":"LOCAL",
                     "appName":"银行","icon":"","scannedAt":2000,"fakeCheckDone":true},
                    {"source":"vivo","packageName":"com.example.new","versionCode":5,
                     "versionName":"2.0","apkSize":456,"status":"PROTECTED","vendor":"娜迦加固",
                     "evidence":["libxloader.so"],"method":"REMOTE_RANGE",
                     "appName":"新应用","icon":"","scannedAt":2000,"fakeCheckDone":true}
                  ]
                }
            """.trimIndent()
            val preview = repo.previewImport(importJson)
            assertEquals(1, preview.added)
            assertEquals(1, preview.conflicts) // 本地胜出但厂商冲突标记
            assertEquals(0, preview.skipped)
            // method 封顶 IMPORTED：导入的 LOCAL 不能覆盖本地实扫
            val written = repo.applyImport(preview)
            assertEquals(2, written)
            val bank = store.recordByKey(HardeningKey("xiaomi", "com.example.bank", 10))
            assertEquals("360企业版", bank?.vendor)
            assertEquals(HardeningMethod.LOCAL, bank?.method)
            assertTrue(bank?.conflict == true)
            val added = store.recordByKey(HardeningKey("vivo", "com.example.new", 5))
            assertEquals(HardeningMethod.IMPORTED, added?.method)

            // 导出往返
            val exported = repo.exportJson()
            val rePreview = repo.previewImport(exported)
            assertEquals(0, rePreview.added)

            // 格式非法整单拒绝
            assertFailsWith<IllegalArgumentException> {
                repo.previewImport("""{"format":"other","version":1,"records":[]}""")
            }
            assertFailsWith<IllegalArgumentException> { repo.previewImport("not json") }
        } finally {
            fixture.close()
        }
        Unit
    }
    @Test
    fun scanStoresAppIdOpenLinkAndBackfillsOldRecord() = runBlocking {
        val store = inMemoryHardeningStore()
        // 老记录：无 appId/openLink（迁移后默认值）
        store.upsertRecord(
            HardeningRecord(
                packageName = "com.example.app",
                versionCode = 100,
                status = HardeningStatus.PROTECTED,
                vendor = "梆梆加固",
                method = HardeningMethod.REMOTE_RANGE,
                source = AppSource.OPPO,
                appName = "示例应用",
                scannedAt = 1000,
            ),
            now = 1000,
        )
        val fixture = Fixture(store = store)
        try {
            // 重扫（手动）带真实 appId/openLink，落库并补齐
            fixture.repository.scanNow(
                testApp(
                    source = AppSource.OPPO,
                    appId = 4242L,
                    openLink = "https://example.com/meta",
                ),
            )
            waitUntil {
                store.recordByKey(HardeningKey("oppo", "com.example.app", 100))?.appId == 4242L
            }
            val record = store.recordByKey(HardeningKey("oppo", "com.example.app", 100))
            assertEquals("https://example.com/meta", record?.openLink)
            // 栏目分页查询同样读回
            val page = store.queryRecords(HardeningQuery())
            assertEquals(4242L, page.first().appId)
            assertEquals("https://example.com/meta", page.first().openLink)
        } finally {
            fixture.close()
        }
        Unit
    }

    @Test
    fun jsonExportImportAppIdOpenLinkAndOldJsonCompatible() {
        val record = HardeningRecord(
            packageName = "com.example.app",
            versionCode = 100,
            status = HardeningStatus.PROTECTED,
            vendor = "梆梆加固",
            method = HardeningMethod.REMOTE_RANGE,
            source = AppSource.OPPO,
            appName = "示例应用",
            scannedAt = 1000,
            appId = 4242L,
            openLink = "https://example.com/meta",
        )
        val exported = HardeningJson.encodeExport(listOf(record), exportedAt = 2000)
        val decoded = HardeningJson.decodeImport(exported).single()
        assertEquals(4242L, decoded.appId)
        assertEquals("https://example.com/meta", decoded.openLink)
        // 旧版导出无 appId/openLink 字段：导入不失败，默认 0/""
        val oldJson = """
            {"format":"appmarket-hardening","version":1,"exportedAt":1,"ruleVersion":1,
             "records":[{"source":"oppo","packageName":"com.example.app","versionCode":100,
              "status":"PROTECTED","vendor":"梆梆加固","method":"REMOTE_RANGE",
              "appName":"示例应用","icon":"","scannedAt":1000,"fakeCheckDone":true}]}
        """.trimIndent()
        val oldDecoded = HardeningJson.decodeImport(oldJson).single()
        assertEquals(0L, oldDecoded.appId)
        assertEquals("", oldDecoded.openLink)
    }

    @Test
    fun loadRecordHitsDbOutsideCacheWindowAndValidatesVersion() = runBlocking {
        val store = inMemoryHardeningStore()
        fun seed(pkg: String, versionCode: Long, versionName: String, vendor: String, scannedAt: Long) =
            store.upsertRecord(
                HardeningRecord(
                    packageName = pkg,
                    versionCode = versionCode,
                    versionName = versionName,
                    status = HardeningStatus.PROTECTED,
                    vendor = vendor,
                    method = HardeningMethod.REMOTE_RANGE,
                    source = AppSource.XIAOMI,
                    appName = "应用-$pkg",
                    scannedAt = scannedAt,
                ),
                now = scannedAt,
            )
        // 目标旧记录 + 3 条更新的记录，缓存窗口 2 时旧记录不在缓存
        seed("com.example.old", 106, "1.0.6.FVJ", "影安", scannedAt = 1000)
        seed("com.example.new1", 1, "1.0", "梆梆加固", scannedAt = 2000)
        seed("com.example.new2", 1, "1.0", "梆梆加固", scannedAt = 3000)
        seed("com.example.new3", 1, "1.0", "梆梆加固", scannedAt = 4000)
        val fixture = Fixture(
            store = store,
            config = HardeningRepositoryImpl.Config(
                schedulerPollMs = 30,
                retryBaseDelayMs = 30,
                cacheWindow = 2,
            ),
        )
        try {
            val repo = fixture.repository
            // 等启动缓存窗口加载完（最新一条进缓存），旧记录应不在缓存
            waitUntil { repo.recordFor(AppSource.XIAOMI, "com.example.new3", 1) != null }
            assertNull(repo.recordFor(AppSource.XIAOMI, "com.example.old", 106))

            // 详情载入：查 DB 命中并回填缓存
            val loaded = repo.loadRecord(AppSource.XIAOMI, "com.example.old", 106, "1.0.6.FVJ")
            assertEquals("影安", loaded?.vendor)
            assertEquals("影安", repo.recordFor(AppSource.XIAOMI, "com.example.old", 106)?.vendor)

            // versionCode 不一致但 versionName 相同：回退最近一条命中，别名键可查
            val byName = repo.loadRecord(AppSource.XIAOMI, "com.example.old", 999, "1.0.6.FVJ")
            assertEquals(106L, byName?.versionCode)
            assertEquals("影安", repo.recordFor(AppSource.XIAOMI, "com.example.old", 999)?.vendor)

            // versionName 不同（新版本）：不套旧结论
            assertNull(repo.loadRecord(AppSource.XIAOMI, "com.example.old", 200, "2.0.0"))
            // versionCode 已知但 versionName 未知：同样不回退
            assertNull(repo.loadRecord(AppSource.XIAOMI, "com.example.old", 200, ""))
            // 版本全未知：接受最近一条
            assertEquals(
                "影安",
                repo.loadRecord(AppSource.XIAOMI, "com.example.old", 0, "")?.vendor,
            )
        } finally {
            fixture.close()
        }
        Unit
    }
}

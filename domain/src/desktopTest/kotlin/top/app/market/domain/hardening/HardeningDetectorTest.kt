package top.app.market.domain.hardening

import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class HardeningDetectorTest {

    private fun detect(probe: ApkProbe): HardeningVerdict = runBlocking {
        HardeningDetector.detect(probe)
    }

    /** 44 条特征表：厂商顺序 + 一个代表特征文件（与 rules.json 顺序一致）。 */
    private val tableCases: List<Pair<String, String>> = listOf(
        "爱加密企业版" to "assets/ijiami.dat",
        "爱加密" to "assets/ijiami.ajm",
        "360企业版" to "lib/arm64-v8a/libjiagu_vip_a64.so",
        "360加固" to "lib/arm64-v8a/libjiagu.so",
        "腾讯御安全企业版" to "lib/arm64-v8a/libshell-superv.2019.so",
        "腾讯御安全" to "lib/arm64-v8a/libtosprotection.armeabi.so",
        "腾讯乐固" to "lib/arm64-v8a/libshell.so",
        "梆梆加固" to "lib/arm64-v8a/libsecexe.so",
        "梆梆加固企业版" to "lib/arm64-v8a/libDexHelper.so",
        "娜迦加固" to "lib/arm64-v8a/libddog.so",
        "通付盾" to "lib/arm64-v8a/libNSaferOnly.so",
        "阿里聚安全" to "assets/aliprotect.dat",
        "阿里加固" to "lib/arm64-v8a/libfakejni.so",
        "支付宝加固" to "lib/arm64-v8a/libashield.so",
        "百度加固" to "lib/arm64-v8a/libbaiduprotect.so",
        "新百度加固" to "lib/arm64-v8a/libsagittarius6.so",
        "网秦加固" to "lib/arm64-v8a/libnqshield.so",
        "网易易盾" to "lib/arm64-v8a/libnesec.so",
        "APKProtect" to "lib/arm64-v8a/libAPKProtect.so",
        "DexProtect" to "lib/arm64-v8a/libdexprotector.so",
        "几维安全" to "lib/arm64-v8a/libkwscmm.so",
        "顶象加固" to "lib/arm64-v8a/libx3g.so",
        "海云安" to "lib/arm64-v8a/libitsec.so",
        "盛大加固" to "lib/arm64-v8a/libapssec.so",
        "瑞星加固" to "lib/arm64-v8a/librsprotect.so",
        "UU安全" to "lib/arm64-v8a/libuusafe.so",
        "中国移动加固" to "lib/arm64-v8a/libcmvmp.so",
        "珊瑚灵御" to "lib/arm64-v8a/libreincp.so",
        "蛮犀加固" to "lib/arm64-v8a/libmanxi.so",
        "深思数盾" to "assets/kqkticwjgzy_a64.so",
        "Arm加固" to "lib/arm64-v8a/libArmEpicVm.so",
        "OPPO加固" to "lib/arm64-v8a/libomas.so",
        "Google加固" to "lib/arm64-v8a/libpairipcore.so",
        "启明星辰" to "lib/arm64-v8a/libvenustech.so",
        "AppShield" to "lib/arm64-v8a/libahope.so",
        "AppSealin加固" to "lib/arm64-v8a/libcovault.so",
        "Nesun加固" to "lib/arm64-v8a/libzprotect.so",
        "Epic加固" to "lib/arm64-v8a/libEP_arm64.so",
        "Epic V3加固" to "lib/arm64-v8a/libEpicVm.so",
        "ShadowSafety" to "lib/arm64-v8a/libShadowSafetyProtect_a64.so",
        "影安" to "lib/arm64-v8a/libabcdProtect_a64.so",
        "影联加固" to "lib/arm64-v8a/libylshell.so",
        "扬帆安全" to "lib/arm64-v8a/libyfboot.so",
        "雪霁遥加固" to "lib/arm64-v8a/libxuejiy.so",
    )

    @Test
    fun ruleTableOrderAndCount() {
        assertEquals(44, HardeningRules.size)
        assertEquals(tableCases.map { it.first }, HardeningRules.map { it.vendor })
        // 3 条 \u0008 正则约定
        val regexPatterns = HardeningRules.flatMap { it.patterns }
            .filter { it.startsWith('\u0008') }
        assertEquals(
            listOf("\u0008libshella-.*\\.so", "\u0008libshellx-.*\\.so", "\u0008libDXWhiteBoxComm-.*\\.so"),
            regexPatterns,
        )
        // 48 种精确厂商名 = 44 表 + 4 硬编码，不简化
        val allVendors = HardeningRules.map { it.vendor }.toSet() +
            setOf("360付费版", "Appdome", "Ducex", "Epic V2")
        assertEquals(48, allVendors.size)
    }

    @Test
    fun allTableVendorsDetected() {
        for ((vendor, file) in tableCases) {
            val verdict = detect(probeWith(listOf(file)))
            assertEquals(HardeningStatus.PROTECTED, verdict.status, vendor)
            assertEquals(vendor, verdict.vendor, file)
            assertTrue(verdict.evidence.isNotEmpty(), vendor)
        }
    }

    @Test
    fun tableOrderIsPriority() {
        // 企业版排在普通版前面
        assertEquals(
            "爱加密企业版",
            detect(probeWith(listOf("assets/ijiami.ajm", "assets/ijiami.dat"))).vendor,
        )
        assertEquals(
            "360企业版",
            detect(
                probeWith(
                    listOf("lib/arm64-v8a/libjiagu.so", "lib/arm64-v8a/libjiagu_vip.so"),
                ),
            ).vendor,
        )
        assertEquals(
            "腾讯御安全企业版",
            detect(
                probeWith(
                    listOf(
                        "lib/arm64-v8a/libshell.so",
                        "lib/arm64-v8a/libshell-superv.2019.so",
                    ),
                ),
            ).vendor,
        )
        // MT 原表顺序：梆梆加固(8) 在梆梆加固企业版(9) 前面，照录不"修正"
        assertEquals(
            "梆梆加固",
            detect(
                probeWith(
                    listOf("lib/arm64-v8a/libDexHelper.so", "lib/arm64-v8a/libsecexe.so"),
                ),
            ).vendor,
        )
    }

    @Test
    fun regexPatternsMatchWholeBasename() {
        assertEquals(
            "腾讯乐固",
            detect(probeWith(listOf("lib/arm64-v8a/libshella-1.2.3.so"))).vendor,
        )
        assertEquals(
            "腾讯乐固",
            detect(probeWith(listOf("lib/arm64-v8a/libshellx-abc.so"))).vendor,
        )
        assertEquals(
            "顶象加固",
            detect(probeWith(listOf("lib/arm64-v8a/libDXWhiteBoxComm-2.0.so"))).vendor,
        )
        // 无连字符后缀不命中正则
        assertEquals(
            HardeningStatus.NONE_DETECTED,
            detect(probeWith(listOf("lib/arm64-v8a/libshella.so"))).status,
        )
        assertEquals(
            HardeningStatus.NONE_DETECTED,
            detect(probeWith(listOf("lib/arm64-v8a/libDXWhiteBoxComm.so"))).status,
        )
    }

    // ---------- 硬编码规则 ----------

    @Test
    fun jiagu360EnterpriseDirectAndElfExempt() {
        // libjg_mc/libjgdtc 不验 ELF
        for (file in listOf("lib/arm64-v8a/libjg_mc.so", "assets/libjgdtc.so")) {
            val verdict = detect(
                probeWith(listOf(file), heads = mapOf(file to "NOPE".encodeToByteArray())),
            )
            assertEquals("360企业版", verdict.vendor, file)
        }
    }

    @Test
    fun jiagu360DynamicEnterpriseVsPaid() {
        val pkg = "cn.com.hzb.mobilebank.per" // 首字母 cchmp
        val signalA = "lib/arm64-v8a/libjgcchmp_a64.so"
        // A+B -> 企业版
        assertEquals(
            "360企业版",
            detect(
                probeWith(
                    listOf(signalA, "assets/libjiagu_mips.a"),
                    packageName = pkg,
                ),
            ).vendor,
        )
        assertEquals(
            "360企业版",
            detect(
                probeWith(
                    listOf(signalA, "assets/libjgcchmp_mips.a"),
                    packageName = pkg,
                ),
            ).vendor,
        )
        assertEquals(
            "360企业版",
            detect(
                probeWith(
                    listOf(signalA, "res/raw/libnativesoHelper_1.ogg"),
                    packageName = pkg,
                ),
            ).vendor,
        )
        // 只有 A -> 付费版
        assertEquals(
            "360付费版",
            detect(probeWith(listOf(signalA), packageName = pkg)).vendor,
        )
        // 只有 B -> 付费版
        assertEquals(
            "360付费版",
            detect(probeWith(listOf("assets/libjiagu_mips.a"), packageName = pkg)).vendor,
        )
        assertEquals(
            "360付费版",
            detect(probeWith(listOf("bttets/payload.bin"), packageName = pkg)).vendor,
        )
        assertEquals(
            "360付费版",
            detect(
                probeWith(listOf("res/raw/libnativesoHelper_2.ogg"), packageName = pkg),
            ).vendor,
        )
        // 首字母对不上 -> 无命中
        assertEquals(
            HardeningStatus.NONE_DETECTED,
            detect(
                probeWith(listOf("lib/arm64-v8a/libjgxyz_a64.so"), packageName = pkg),
            ).status,
        )
    }

    @Test
    fun shensiDynamic() {
        assertEquals(
            "深思数盾",
            detect(
                probeWith(listOf("assets/b_a64.so"), applicationClass = "a.b"),
            ).vendor,
        )
        // Application 不是恰好两段 -> 不走动态规则
        assertEquals(
            HardeningStatus.NONE_DETECTED,
            detect(
                probeWith(listOf("assets/c_a64.so"), applicationClass = "a.b.c"),
            ).status,
        )
        // 文件不在 assets 根下 -> 不命中
        assertEquals(
            HardeningStatus.NONE_DETECTED,
            detect(
                probeWith(listOf("assets/sub/b_a64.so"), applicationClass = "a.b"),
            ).status,
        )
    }

    @Test
    fun najiaDynamic() {
        val proxyTypes = setOf(
            "Lcom/Proxy/Defines;", "Lcom/Proxy/Helper;", "Lcom/Proxy/VLibrary;",
        )
        assertEquals(
            "娜迦加固",
            detect(
                probeWith(
                    listOf("lib/arm64-v8a/libxloader.so"),
                    dexInfo = dexInfo(classCount = 50, classTypes = proxyTypes),
                ),
            ).vendor,
        )
        // 缺一个 Proxy 类 -> 不命中
        assertEquals(
            HardeningStatus.NONE_DETECTED,
            detect(
                probeWith(
                    listOf("lib/arm64-v8a/libvenus.so"),
                    dexInfo = dexInfo(
                        classCount = 50,
                        classTypes = proxyTypes - "Lcom/Proxy/VLibrary;",
                    ),
                ),
            ).status,
        )
        // 类数 >=100 -> 不走娜迦动态
        assertEquals(
            HardeningStatus.NONE_DETECTED,
            detect(
                probeWith(
                    listOf("lib/arm64-v8a/libgeiri.so"),
                    dexInfo = dexInfo(classCount = 150, classTypes = proxyTypes),
                ),
            ).status,
        )
    }

    @Test
    fun aliDynamic() {
        val pkg = "com.example.app"
        assertEquals(
            "阿里加固",
            detect(
                probeWith(
                    listOf("lib/arm64-v8a/lib${pkg}_alijtca_plus.so"),
                    packageName = pkg,
                    applicationClass = "com.ali.mobisecenhance.ld.StubApplication",
                ),
            ).vendor,
        )
        assertEquals(
            "阿里加固",
            detect(
                probeWith(
                    listOf("lib/arm64-v8a/lib${pkg}_shell_alijtca_plus.so"),
                    packageName = pkg,
                    applicationClass = "com.ali.mobisecenhance.ld.StubApplication",
                ),
            ).vendor,
        )
        // Application 不对 -> 不命中
        assertEquals(
            HardeningStatus.NONE_DETECTED,
            detect(
                probeWith(
                    listOf("lib/arm64-v8a/lib${pkg}_alijtca_plus.so"),
                    packageName = pkg,
                    applicationClass = "com.example.app.MyApp",
                ),
            ).status,
        )
    }

    @Test
    fun appdomeDynamic() {
        assertEquals(
            "Appdome",
            detect(
                probeWith(
                    listOf("lib/arm64-v8a/libloader.so"),
                    dexInfo = dexInfo(classTypes = setOf("Lruntime/loading/Setup;")),
                ),
            ).vendor,
        )
        assertEquals(
            "Appdome",
            detect(
                probeWith(
                    listOf("lib/arm64-v8a/libloader.so"),
                    dexInfo = dexInfo(
                        classTypes = setOf("Landroid/support/v4/soft/ApplicationMain;"),
                    ),
                ),
            ).vendor,
        )
        // 只有 libloader.so（常见自研库名）无类名证据 -> 不误判
        assertEquals(
            HardeningStatus.NONE_DETECTED,
            detect(probeWith(listOf("lib/arm64-v8a/libloader.so"))).status,
        )
    }

    @Test
    fun newBaiduDynamicUsesTableWhitelist() {
        val appInfo = "Lcom/sagittarius/v6/AppInfo;"
        // 白名单内类占绝大多数 -> 通过伪检
        val shellTypes = businessTypes(150, "Lcom/sagittarius/v6/C") + appInfo
        val verdict = detect(
            probeWith(
                listOf("lib/arm64-v8a/libfoo.so"),
                applicationClass = "com.sagittarius.v6.StubApplication",
                dexInfo = dexInfo(
                    classCount = shellTypes.size,
                    classTypes = shellTypes,
                    activityStubLike = false,
                ),
            ),
        )
        assertEquals("新百度加固", verdict.vendor)
        assertEquals(HardeningStatus.PROTECTED, verdict.status)
        // 业务类占绝大多数 -> 不是免检，判伪
        val business = businessTypes(150) + appInfo
        val fake = detect(
            probeWith(
                listOf("lib/arm64-v8a/libfoo.so"),
                applicationClass = "com.sagittarius.v6.StubApplication",
                dexInfo = dexInfo(
                    classCount = business.size,
                    classTypes = business,
                    activityStubLike = false,
                ),
            ),
        )
        assertEquals(HardeningStatus.FAKE, fake.status)
        assertEquals("新百度加固", fake.vendor)
    }

    @Test
    fun ducexDynamic() {
        assertEquals(
            "Ducex",
            detect(
                probeWith(
                    listOf("lib/arm64-v8a/libducex.so"),
                    applicationClass = "com.m.a.DuceApplication",
                ),
            ).vendor,
        )
        assertEquals(
            "Ducex",
            detect(
                probeWith(
                    listOf("lib/arm64-v8a/libcheckov.so"),
                    applicationClass = "com.allure2.view.AggregatorApplication",
                ),
            ).vendor,
        )
        // Ducex 免伪检：业务 dex 也不判伪
        val verdict = detect(
            probeWith(
                listOf("lib/arm64-v8a/libducex.so"),
                applicationClass = "com.m.a.DuceApplication",
                dexInfo = dexInfo(
                    classCount = 5000,
                    classTypes = businessTypes(500),
                    activityStubLike = false,
                ),
            ),
        )
        assertEquals(HardeningStatus.PROTECTED, verdict.status)
        assertTrue(verdict.fakeCheckDone)
    }

    @Test
    fun kiwiAndEpicV2OverrideEarlierMatch() {
        val jiagu = listOf("lib/arm64-v8a/libjiagu_vip_a64.so")
        assertEquals(
            "几维安全",
            detect(
                probeWith(jiagu, applicationClass = "com.kiwivm.security.MultiDexApplication"),
            ).vendor,
        )
        for (app in listOf("Epic.ProtectApp", "Epic.StartupApp", "Epic.SoLoader")) {
            assertEquals(
                "Epic V2",
                detect(probeWith(jiagu, applicationClass = app)).vendor,
                app,
            )
        }
        // 无其它特征时覆盖规则本身也能命中
        assertEquals(
            "Epic V2",
            detect(probeWith(applicationClass = "Epic.ProtectApp")).vendor,
        )
    }

    @Test
    fun hardcodedOrder() {
        // 360 动态在深思之前
        assertEquals(
            "360付费版",
            detect(
                probeWith(
                    listOf("lib/arm64-v8a/libjgcea_a64.so", "assets/b_a64.so"),
                    packageName = "com.example.app",
                    applicationClass = "a.b",
                ),
            ).vendor,
        )
        // 深思在娜迦之前
        val proxyTypes = setOf(
            "Lcom/Proxy/Defines;", "Lcom/Proxy/Helper;", "Lcom/Proxy/VLibrary;",
        )
        assertEquals(
            "深思数盾",
            detect(
                probeWith(
                    listOf("assets/b_a64.so", "lib/arm64-v8a/libxloader.so"),
                    applicationClass = "a.b",
                    dexInfo = dexInfo(classCount = 50, classTypes = proxyTypes),
                ),
            ).vendor,
        )
    }

    // ---------- basename 收集 / ELF ----------

    @Test
    fun basenameCollectionScope() {
        // res/ 下不收录
        assertEquals(
            HardeningStatus.NONE_DETECTED,
            detect(probeWith(listOf("res/raw/libshell.so"))).status,
        )
        // assets 子目录、根目录收录
        assertEquals(
            "腾讯乐固",
            detect(probeWith(listOf("assets/sub/libshell.so"))).vendor,
        )
        assertEquals("腾讯乐固", detect(probeWith(listOf("libshell.so"))).vendor)
        // 目录条目不收录
        assertEquals(
            HardeningStatus.NONE_DETECTED,
            detect(probeWith(listOf("assets/libshell.so/"))).status,
        )
    }

    @Test
    fun elfVerification() {
        val file = "lib/arm64-v8a/libshell.so"
        // 非 ELF -> 已验证排除，报未检测到
        assertEquals(
            HardeningStatus.NONE_DETECTED,
            detect(probeWith(listOf(file), heads = mapOf(file to "NOPE".encodeToByteArray()))).status,
        )
        // 不足 4 字节 -> 非 ELF
        assertEquals(
            HardeningStatus.NONE_DETECTED,
            detect(probeWith(listOf(file), heads = mapOf(file to byteArrayOf(0x7F, 'E'.code.toByte())))).status,
        )
        // ELF 头取不到 -> 扫不了，UNKNOWN 不冒充未检测到
        val unknown = detect(probeWith(listOf(file), heads = mapOf(file to null)))
        assertEquals(HardeningStatus.UNKNOWN, unknown.status)
        assertTrue(unknown.evidence.any { it.contains("libshell.so") })
        // 非候选 .so 不取字节，取不到也不影响 NONE
        val probe = probeWith(
            listOf("lib/arm64-v8a/libfoo.so"),
            heads = mapOf("lib/arm64-v8a/libfoo.so" to null),
        )
        assertEquals(HardeningStatus.NONE_DETECTED, detect(probe).status)
        assertFalse(probe.requestedHeads.contains("lib/arm64-v8a/libfoo.so"))
    }

    @Test
    fun noClassesDexIsUnknown() {
        assertEquals(
            HardeningStatus.UNKNOWN,
            detect(probeWith(listOf("lib/arm64-v8a/libshell.so"), includeDex = false)).status,
        )
        assertEquals(
            HardeningStatus.UNKNOWN,
            detect(probeWith(listOf("lib/arm64-v8a/libshell.so"), dexEntrySize = 199)).status,
        )
        // 恰好 200 字节继续判定
        assertEquals(
            "腾讯乐固",
            detect(probeWith(listOf("lib/arm64-v8a/libshell.so"), dexEntrySize = 200)).vendor,
        )
        assertEquals(
            HardeningStatus.UNKNOWN,
            detect(FakeProbe(entries = emptyList())).status,
        )
        // 扫过无特征是 NONE_DETECTED，与 UNKNOWN 严格区分
        assertEquals(
            HardeningStatus.NONE_DETECTED,
            detect(probeWith(listOf("lib/arm64-v8a/libfoo.so", "assets/config.json"))).status,
        )
    }

    // ---------- 伪加固校验 ----------

    @Test
    fun fakeCheckExemptWhitelist() {
        // 百度加固 c=[""] 免检
        val verdict = detect(
            probeWith(
                listOf("lib/arm64-v8a/libbaiduprotect.so"),
                dexInfo = dexInfo(
                    classCount = 5000,
                    classTypes = businessTypes(500),
                    activityStubLike = false,
                ),
            ),
        )
        assertEquals(HardeningStatus.PROTECTED, verdict.status)
        assertTrue(verdict.fakeCheckDone)
    }

    @Test
    fun fakeCheckClassCountThreshold() {
        val file = listOf("lib/arm64-v8a/libjiagu.so") // 360加固，无白名单
        assertEquals(
            HardeningStatus.PROTECTED,
            detect(
                probeWith(
                    file,
                    dexInfo = dexInfo(
                        classCount = 99,
                        classTypes = businessTypes(99),
                        activityStubLike = false,
                    ),
                ),
            ).status,
        )
        val fake = detect(
            probeWith(
                file,
                dexInfo = dexInfo(
                    classCount = 100,
                    classTypes = businessTypes(100),
                    activityStubLike = false,
                ),
            ),
        )
        assertEquals(HardeningStatus.FAKE, fake.status)
        assertEquals("360加固", fake.vendor)
        assertTrue(fake.fakeCheckDone)
        // Activity 壳桩形态通过
        assertEquals(
            HardeningStatus.PROTECTED,
            detect(
                probeWith(
                    file,
                    dexInfo = dexInfo(
                        classCount = 100,
                        classTypes = businessTypes(100),
                        activityStubLike = true,
                    ),
                ),
            ).status,
        )
    }

    @Test
    fun fakeCheckLargeDexExempt() {
        val file = listOf("lib/arm64-v8a/libjiagu.so")
        val bigDex = 21L * 1024 * 1024
        assertEquals(
            HardeningStatus.PROTECTED,
            detect(
                probeWith(
                    file,
                    dexEntrySize = bigDex,
                    dexInfo = dexInfo(
                        classCount = 5000,
                        classTypes = businessTypes(500),
                        activityStubLike = false,
                        size = bigDex,
                    ),
                ),
            ).status,
        )
        // dexInfo 取不到但条目大小已知 >20MB：免检结论成立
        val verdict = detect(probeWith(file, dexEntrySize = bigDex, dexInfo = null))
        assertEquals(HardeningStatus.PROTECTED, verdict.status)
        assertTrue(verdict.fakeCheckDone)
    }

    @Test
    fun fakeCheckWhitelistOutsideCount() {
        val file = listOf("assets/ijiami.ajm") // 爱加密，白名单 okhttp3/arouter
        val shellTypes = businessTypes(200, "Lokhttp3/C") + businessTypes(50)
        assertEquals(
            HardeningStatus.PROTECTED,
            detect(
                probeWith(
                    file,
                    dexInfo = dexInfo(
                        classCount = shellTypes.size,
                        classTypes = shellTypes,
                        activityStubLike = false,
                    ),
                ),
            ).status,
        )
        val business = businessTypes(200, "Lokhttp3/C") + businessTypes(150)
        assertEquals(
            HardeningStatus.FAKE,
            detect(
                probeWith(
                    file,
                    dexInfo = dexInfo(
                        classCount = business.size,
                        classTypes = business,
                        activityStubLike = false,
                    ),
                ),
            ).status,
        )
        // 白名单外多但 Activity 是壳桩 -> 通过
        assertEquals(
            HardeningStatus.PROTECTED,
            detect(
                probeWith(
                    file,
                    dexInfo = dexInfo(
                        classCount = business.size,
                        classTypes = business,
                        activityStubLike = true,
                    ),
                ),
            ).status,
        )
    }

    @Test
    fun fakeCheckWhitelistUnderscorePrefix() {
        // 顶象白名单含 _se_ 这类根包类名前缀，前缀转换不能加尾斜杠
        val types = businessTypes(200, "L_se_C") + businessTypes(50)
        val verdict = detect(
            probeWith(
                listOf("lib/arm64-v8a/libx3g.so"),
                dexInfo = dexInfo(
                    classCount = types.size,
                    classTypes = types,
                    activityStubLike = false,
                ),
            ),
        )
        assertEquals(HardeningStatus.PROTECTED, verdict.status)
        assertEquals("顶象加固", verdict.vendor)
    }

    @Test
    fun fakeCheckDexUnavailableDoesNotJudgeFake() {
        val file = listOf("lib/arm64-v8a/libjiagu.so")
        // dex 整个取不到
        val noDex = detect(probeWith(file, dexInfo = null))
        assertEquals(HardeningStatus.PROTECTED, noDex.status)
        assertFalse(noDex.fakeCheckDone)
        // dex 只取到头（类数已知、类清单/Activity 不知）
        val headOnly = detect(
            probeWith(
                file,
                dexInfo = dexInfo(
                    classCount = 5000,
                    classTypes = null,
                    activityStubLike = null,
                    activityCheckComplete = false,
                ),
            ),
        )
        assertEquals(HardeningStatus.PROTECTED, headOnly.status)
        assertFalse(headOnly.fakeCheckDone)
        // dex 完整取到、类数不少、却无壳桩 Activity -> 判伪
        val complete = detect(
            probeWith(
                file,
                dexInfo = dexInfo(
                    classCount = 500,
                    classTypes = businessTypes(500),
                    activityStubLike = null,
                    activityCheckComplete = true,
                ),
            ),
        )
        assertEquals(HardeningStatus.FAKE, complete.status)
        // 同样形态但 dex 没取全 -> 不判伪
        val incomplete = detect(
            probeWith(
                file,
                dexInfo = dexInfo(
                    classCount = 500,
                    classTypes = businessTypes(500),
                    activityStubLike = null,
                    activityCheckComplete = false,
                ),
            ),
        )
        assertEquals(HardeningStatus.PROTECTED, incomplete.status)
        assertFalse(incomplete.fakeCheckDone)
    }
}

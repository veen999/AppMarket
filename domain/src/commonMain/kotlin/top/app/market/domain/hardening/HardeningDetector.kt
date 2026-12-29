package top.app.market.domain.hardening

/**
 * 加固识别引擎：移植 MT管理器 v2.26.13 的判定逻辑（见逆向报告）。
 *
 * 顺序：文件名集合收集（assets/lib/根目录 basename，.so 验 ELF）
 * → 硬编码优先检查 → 44 条特征表顺序匹配 → 伪加固校验。
 * 几维安全 / Epic V2 为覆盖式（不判断前面是否命中）。
 *
 * 与 MT 的差异（有意）：MT 检测异常/无 classes.dex 时显示「未检测到加固」，
 * 本引擎返回 [HardeningStatus.UNKNOWN]，避免把扫不了误报成未加固。
 */
object HardeningDetector {

    const val RULE_VERSION = 1

    private val ElfMagic = byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte())

    /** 不验 ELF 直接收录的两个 360 企业版文件名。 */
    private val ElfExempt = setOf("libjg_mc.so", "libjgdtc.so")

    private val JiaguVipFiles = listOf(
        "libjg_mc.so", "libjgdtc.so",
        "libjiagu_vip.so", "libjiagu_vip_a64.so", "libjiagu_vip_x86.so", "libjiagu_vip_x64.so",
    )

    suspend fun detect(probe: ApkProbe): HardeningVerdict {
        val entries = probe.entries
        if (entries.isEmpty()) return unknown("empty-apk")
        val classesDex = entries.firstOrNull { it.name == "classes.dex" }
        // 条目大小未知（-1）时退回 dexInfo 的大小判断；两者都未知则不凭空判 UNKNOWN，
        // 交给后续规则（探针正常实现应给出中央目录里的真实大小）。
        val dexSize = when {
            classesDex == null -> -1L
            classesDex.size >= 0 -> classesDex.size
            else -> probe.dexInfo?.size ?: -1L
        }
        if (classesDex == null || dexSize in 0 until 200) {
            return unknown("no-classes-dex")
        }

        val collected = collectBaseNames(probe, candidateBaseNames(probe.packageName.orEmpty()))
        val names = collected.names
        val fullPaths = entries.map { it.name }
        val packageName = probe.packageName.orEmpty()
        val applicationClass = probe.applicationClass

        var matched: Matched? = null

        // 1) 360企业版直判
        JiaguVipFiles.firstOrNull { it in names }?.let {
            matched = Matched("360企业版", listOf(it), classPrefixes = null)
        }

        // 2) 360 动态规则：包名首字母库名（信号A）+ mips/helper 条目（信号B）
        if (matched == null && packageName.isNotBlank()) {
            val initials = packageName.split('.').filter { it.isNotEmpty() }
                .joinToString("") { it.first().toString() }
            val dynamicBase = "libjg$initials"
            val signalA = listOf(".so", "_a64.so", "_x86.so", "_x64.so")
                .map { dynamicBase + it }.firstOrNull { it in names }
            val signalB = fullPaths.firstOrNull { path ->
                path.startsWith("bttets/") ||
                    path.endsWith("assets/libjiagu_mips.a") ||
                    path.endsWith("assets/${dynamicBase}_mips.a") ||
                    path.endsWith("raw/libnativesoHelper_1.ogg") ||
                    path.endsWith("raw/libnativesoHelper_2.ogg")
            }
            matched = when {
                signalA != null && signalB != null ->
                    Matched("360企业版", listOf(signalA, signalB), null)
                signalA != null -> Matched("360付费版", listOf(signalA), null)
                signalB != null -> Matched("360付费版", listOf(signalB), null)
                else -> null
            }
        }

        // 3) 深思数盾动态：Application 类名恰好两段
        if (matched == null && applicationClass != null) {
            val parts = applicationClass.split('.')
            if (parts.size == 2) {
                val hit = listOf("_a32.so", "_a64.so", "_x86.so", "_x64.so")
                    .map { "assets/${parts[1]}$it" }
                    .firstOrNull { candidate -> fullPaths.any { it == candidate } }
                if (hit != null) matched = Matched("深思数盾", listOf(hit), null)
            }
        }

        // 4) 娜迦加固：特征库 + dex 类数 <100 + 三个 Proxy 类齐全
        if (matched == null) {
            val lib = listOf("libxloader.so", "libvenus.so", "libgeiri.so")
                .firstOrNull { it in names }
            val dex = probe.dexInfo
            if (lib != null && dex != null && dex.classCount in 0 until 100) {
                val types = dex.classTypes
                val required = listOf(
                    "Lcom/Proxy/Defines;", "Lcom/Proxy/Helper;", "Lcom/Proxy/VLibrary;",
                )
                if (types != null && required.all { it in types }) {
                    matched = Matched("娜迦加固", listOf(lib) + required, null)
                }
            }
        }

        // 5) 阿里加固动态
        if (matched == null &&
            applicationClass == "com.ali.mobisecenhance.ld.StubApplication" &&
            packageName.isNotBlank()
        ) {
            val hit = listOf(
                "lib${packageName}_alijtca_plus.so",
                "lib${packageName}_shell_alijtca_plus.so",
            ).firstOrNull { it in names }
            if (hit != null) {
                // 与特征表「阿里加固」一致：无白名单（逆向报告未提动态规则另有白名单）
                matched = Matched("阿里加固", listOf(hit), null)
            }
        }

        // 6) Appdome
        if (matched == null && "libloader.so" in names) {
            val types = probe.dexInfo?.classTypes
            val hit = listOf(
                "Lruntime/loading/Setup;",
                "Landroid/support/v4/soft/ApplicationMain;",
            ).firstOrNull { types?.contains(it) == true }
            if (hit != null) matched = Matched("Appdome", listOf("libloader.so", hit), null)
        }

        // 7) 新百度加固
        if (matched == null && applicationClass == "com.sagittarius.v6.StubApplication") {
            if (probe.dexInfo?.classTypes?.contains("Lcom/sagittarius/v6/AppInfo;") == true) {
                // 伪检白名单用特征表「新百度加固」那条（16 个前缀），不是免检
                matched = Matched(
                    "新百度加固",
                    listOf(applicationClass, "Lcom/sagittarius/v6/AppInfo;"),
                    HardeningRules.firstOrNull { it.vendor == "新百度加固" }?.classPrefixes,
                )
            }
        }

        // 8) Ducex
        if (matched == null) {
            matched = when {
                applicationClass == "com.m.a.DuceApplication" && "libducex.so" in names ->
                    Matched("Ducex", listOf(applicationClass, "libducex.so"), listOf(""))
                applicationClass == "com.allure2.view.AggregatorApplication" &&
                    "libcheckov.so" in names ->
                    Matched("Ducex", listOf(applicationClass, "libcheckov.so"), listOf(""))
                else -> null
            }
        }

        // 9) 几维安全 / Epic V2：覆盖式，不判断前面是否已命中
        when (applicationClass) {
            "com.kiwivm.security.MultiDexApplication" ->
                matched = Matched("几维安全", listOf(applicationClass), null)
            "Epic.ProtectApp", "Epic.StartupApp", "Epic.SoLoader" ->
                matched = Matched("Epic V2", listOf(applicationClass), null)
        }

        // 10) 44 条特征表顺序匹配
        if (matched == null) {
            matched = matchRuleTable(names)
        }

        val hit = matched ?: return if (collected.unverifiedCandidate != null) {
            // 候选 .so 的 ELF 头没取到：可能漏掉命中，不能报「未检测到」
            unknown("elf-unverified:${collected.unverifiedCandidate}")
        } else {
            HardeningVerdict(HardeningStatus.NONE_DETECTED)
        }
        return applyFakeCheck(hit, probe, dexSize)
    }

    private data class Matched(
        val vendor: String,
        val evidence: List<String>,
        val classPrefixes: List<String>?,
    )

    private fun unknown(reason: String) =
        HardeningVerdict(HardeningStatus.UNKNOWN, evidence = listOf(reason))

    /** 收集结果。[unverifiedCandidate] 是 ELF 头没取到的候选 .so（无命中时判 UNKNOWN）。 */
    private data class CollectedNames(
        val names: Set<String>,
        val unverifiedCandidate: String?,
    )

    /**
     * 收集 basename 集合：只收 assets/、lib/、根目录文件；
     * .so 须 ELF 魔数（libjg_mc/libjgdtc 例外）。
     * ELF 字节取不到（entryHead 返回 null）不收录、但记为未验证候选：
     * 有其它命中照常判定，无命中时返回 UNKNOWN 而非 NONE_DETECTED。
     * 取到字节但非 ELF（含不足 4 字节）是已验证的非壳文件，直接排除。
     */
    /** 可能命中任一规则的 basename 集合；非候选 .so 不取字节验 ELF（省远程流量）。 */
    private fun candidateBaseNames(packageName: String): (String) -> Boolean {
        val exact = HashSet<String>()
        val regexes = ArrayList<Regex>()
        for (rule in HardeningRules) {
            for (pattern in rule.patterns) {
                if (pattern.startsWith('\u0008')) regexes += Regex(pattern.substring(1))
                else exact += pattern
            }
        }
        exact += JiaguVipFiles
        exact += listOf(
            "libxloader.so", "libvenus.so", "libgeiri.so", "libloader.so",
            "libducex.so", "libcheckov.so",
        )
        if (packageName.isNotBlank()) {
            val initials = packageName.split('.').filter { it.isNotEmpty() }
                .joinToString("") { it.first().toString() }
            listOf(".so", "_a64.so", "_x86.so", "_x64.so")
                .forEach { exact += "libjg$initials$it" }
            exact += "lib${packageName}_alijtca_plus.so"
            exact += "lib${packageName}_shell_alijtca_plus.so"
        }
        return { base -> base in exact || regexes.any { it.matches(base) } }
    }

    private suspend fun collectBaseNames(
        probe: ApkProbe,
        isCandidate: (String) -> Boolean,
    ): CollectedNames {
        val names = HashSet<String>()
        var unverifiedCandidate: String? = null
        for (entry in probe.entries) {
            val path = entry.name
            if (path.endsWith("/")) continue
            val included = path.startsWith("assets/") || path.startsWith("lib/") || '/' !in path
            if (!included) continue
            val base = entry.baseName
            if (base.isEmpty()) continue
            if (!isCandidate(base)) continue
            if (!base.endsWith(".so") || base in ElfExempt) {
                names += base
            } else {
                val head = probe.entryHead(path, 4)
                when {
                    head == null -> if (unverifiedCandidate == null) unverifiedCandidate = base
                    head.size >= 4 &&
                        head[0] == ElfMagic[0] && head[1] == ElfMagic[1] &&
                        head[2] == ElfMagic[2] && head[3] == ElfMagic[3] -> names += base
                    // 取到字节但非 ELF：已验证排除，不算未验证
                }
            }
        }
        return CollectedNames(names, unverifiedCandidate)
    }

    private fun matchRuleTable(names: Set<String>): Matched? {
        for (rule in HardeningRules) {
            for (pattern in rule.patterns) {
                val hit = if (pattern.startsWith('\u0008')) {
                    val regex = Regex(pattern.substring(1))
                    names.firstOrNull { regex.matches(it) }
                } else {
                    pattern.takeIf { it in names }
                }
                if (hit != null) return Matched(rule.vendor, listOf(hit), rule.classPrefixes)
            }
        }
        return null
    }

    /**
     * 伪加固校验（MT 逻辑）：
     * - 白名单 [""] 免检；dex 类数 <100 免检（无白名单时 MT 明文如此，
     *   有白名单时白名单外类数必然也 <100，结果相同）；dex >20MB 免检；
     * - 有白名单时白名单外类数 <100 通过（前缀转 `Lcom/...` 形式直接 startsWith，
     *   不加尾斜杠，否则 `_se_`/`okhttp`/`a.a` 这类前缀永远匹配不上）；
     * - 否则看 Activity 子类 on* 方法形态（壳桩通过、业务形态判伪）；
     * - dex 取不到/没取全时不判伪，标 fakeCheckDone=false 降置信度；
     *   dex 完整取到却没有壳桩 Activity，按 MT 判伪。
     */
    private fun applyFakeCheck(hit: Matched, probe: ApkProbe, dexEntrySize: Long): HardeningVerdict {
        val prefixes = hit.classPrefixes
        if (prefixes != null && prefixes.any { it.isEmpty() }) {
            return protected(hit, fakeCheckDone = true)
        }
        val dex = probe.dexInfo
        val dexSize = maxOf(dexEntrySize, dex?.size ?: -1L)
        if (dexSize > 20L * 1024 * 1024) return protected(hit, fakeCheckDone = true)
        if (dex == null) return protected(hit, fakeCheckDone = false)
        val types = dex.classTypes
        val effectiveClassCount = if (dex.classCount >= 0) dex.classCount else types?.size ?: -1
        if (effectiveClassCount in 0 until 100) {
            return protected(hit, fakeCheckDone = true)
        }
        if (prefixes != null && types != null) {
            val allowed = prefixes.map { "L" + it.replace('.', '/') }
            val outside = types.count { type -> allowed.none { type.startsWith(it) } }
            if (outside < 100) return protected(hit, fakeCheckDone = true)
        }
        return when (dex.activityStubLike) {
            true -> protected(hit, fakeCheckDone = true)
            false -> fake(hit)
            null -> if (types != null && dex.activityCheckComplete) {
                // dex 完整解析过、类数也不少，却没有任何壳桩 Activity：业务 dex
                fake(hit)
            } else {
                protected(hit, fakeCheckDone = false)
            }
        }
    }

    private fun fake(hit: Matched) = HardeningVerdict(
        status = HardeningStatus.FAKE,
        vendor = hit.vendor,
        evidence = hit.evidence,
        fakeCheckDone = true,
    )

    private fun protected(hit: Matched, fakeCheckDone: Boolean) = HardeningVerdict(
        status = HardeningStatus.PROTECTED,
        vendor = hit.vendor,
        evidence = hit.evidence,
        fakeCheckDone = fakeCheckDone,
    )
}

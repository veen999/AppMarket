package top.app.market.domain.hardening

import top.app.market.domain.model.market.AppSource

/** 加固识别状态。四种严格区分：扫不了是 [UNKNOWN]，绝不冒充 [NONE_DETECTED]。 */
enum class HardeningStatus {
    /** 已加固，[HardeningRecord.vendor] 为厂商显示名。 */
    PROTECTED,

    /** 命中厂商特征但伪加固校验未通过（只塞了壳文件、dex 还是业务代码）。 */
    FAKE,

    /** 完整扫过、无任何特征命中。 */
    NONE_DETECTED,

    /** 没扫过或扫不了（Range 被拒、网络失败、包损坏等）。 */
    UNKNOWN,
}

/** 识别方式，按可信度从高到低：本地实扫 > 远程 Range > 导入。 */
enum class HardeningMethod(val priority: Int) {
    LOCAL(3),
    REMOTE_RANGE(2),
    IMPORTED(1),
}

/** 归一化 APK MD5：仅 32 位十六进制（大小写均可）返回小写值，其余（64 位 SHA256 等）返回 null。 */
fun String?.normalizedApkMd5(): String? =
    this?.trim()?.lowercase()?.takeIf { it.length == 32 && it.all { c -> c in '0'..'9' || c in 'a'..'f' } }

/** 归一化 APK SHA256：仅 64 位十六进制返回小写值，其余返回 null。 */
fun String?.normalizedApkSha256(): String? =
    this?.trim()?.lowercase()?.takeIf { it.length == 64 && it.all { c -> c in '0'..'9' || c in 'a'..'f' } }

/**
 * 一条识别记录 = 一个具体版本。缓存键 (渠道, packageName, versionCode)，
 * 同渠道同包同版本跳过重扫；历史版本各一条、永不按包名覆盖。
 */
data class HardeningRecord(
    val packageName: String,
    val versionCode: Long,
    val versionName: String = "",
    val apkSize: Long = 0L,
    /** APK 文件 MD5（小写 32 位十六进制），渠道给 MD5 时填。 */
    val apkMd5: String? = null,
    /** APK 文件 SHA256（小写 64 位十六进制），渠道给 SHA256 时填。 */
    val apkSha256: String? = null,
    val status: HardeningStatus = HardeningStatus.UNKNOWN,
    /** 厂商显示名（MT 精确名，如 360企业版）；未加固/未识别为 null。 */
    val vendor: String? = null,
    /** 命中的文件名/类名等证据。 */
    val evidence: List<String> = emptyList(),
    val method: HardeningMethod = HardeningMethod.IMPORTED,
    val source: AppSource? = null,
    /** 栏目展示快照，源站下架也能显示。 */
    val appName: String = "",
    val icon: String = "",
    val ruleVersion: Int = HardeningDetector.RULE_VERSION,
    val scannedAt: Long = 0L,
    /** 合并时与胜者厂商冲突过（详情证据里可见）。 */
    val conflict: Boolean = false,
    /** 伪加固校验是否完整执行过；远程只命中文件名时为 false，置信度降一档。 */
    val fakeCheckDone: Boolean = false,
    /** 渠道内 appId 快照（栏目点详情/安装用；本地/导入无渠道为 0）。 */
    val appId: Long = 0L,
    /** 渠道下载链接快照（MarketAppInfo.openLink；无为 ""）。 */
    val openLink: String = "",
) {
    val key: HardeningKey get() = HardeningKey(source?.token ?: "", packageName, versionCode)
}

/** 缓存键 = 渠道 token（本地/导入无渠道为空串）+ 包名 + versionCode。 */
data class HardeningKey(
    val channel: String,
    val packageName: String,
    val versionCode: Long,
)

/** 扫描对象类别（软件/游戏优先设置与队列排序用）。 */
enum class HardeningCategory { APP, GAME }

/** 扫描优先级设置：应用优先 / 游戏优先。 */
enum class HardeningScanPriority { APP_FIRST, GAME_FIRST }

/** 加固设置快照（渠道开关默认全关、线程数 1–16 默认 4）。 */
data class HardeningSettings(
    val enabledChannels: Set<AppSource> = emptySet(),
    val priority: HardeningScanPriority = HardeningScanPriority.APP_FIRST,
    val threadCount: Int = 4,
    val wifiOnly: Boolean = false,
    /** 扫描暂停（持久化）：调度器不领取新任务，手动立即识别不受影响。 */
    val paused: Boolean = false,
)

/** 扫描队列进度（设置页/加固栏目可观测）。 */
data class HardeningQueueState(
    val pending: Int = 0,
    val running: Int = 0,
    val doneThisSession: Int = 0,
    val failedThisSession: Int = 0,
)

/** 加固栏目统计。 */
data class HardeningStats(
    val identified: Long = 0,
    val protectedCount: Long = 0,
    val vendorCount: Long = 0,
)

/** 栏目分页查询条件（statuses 为空表示只看已加固）。 */
data class HardeningQuery(
    val statuses: Set<HardeningStatus> = setOf(HardeningStatus.PROTECTED),
    val vendor: String? = null,
    val source: AppSource? = null,
    val keyword: String = "",
    val limit: Int = 60,
    val offset: Int = 0,
)

/** 一条文件名特征规则。[patterns] 中以 '\u0008' 开头的是正则。 */
data class HardeningRule(
    val vendor: String,
    val patterns: List<String>,
    /** 伪检类前缀白名单；null=无白名单，listOf("")=等效免伪检。 */
    val classPrefixes: List<String>? = null,
)

/** APK 内一个 ZIP 条目（中央目录或本地 ZipFile 枚举得到）。 */
data class ApkEntry(
    val name: String,
    val size: Long = -1L,
    val compressedSize: Long = -1L,
    val method: Int = 0,
    val localHeaderOffset: Long = -1L,
) {
    val baseName: String get() = name.substringAfterLast('/')
}

/** classes.dex 解析结果（伪检与类名规则用）。字段为 null 表示没取到。 */
data class DexInfo(
    val size: Long = -1L,
    val classCount: Int = -1,
    /** 全部类类型名，如 Lcom/Proxy/Defines; */
    val classTypes: Set<String>? = null,
    /** Activity 子类 on* 方法形态：true=壳桩形态，false=业务形态，null=无法判断。 */
    val activityStubLike: Boolean? = null,
    /**
     * Activity 形态检查是否完整跑完（dex 字节截断时为 false）。
     * 伪检据此区分「dex 取到了但无壳桩 Activity」（判伪）与「dex 没取全」（不判伪）。
     */
    val activityCheckComplete: Boolean = true,
)

/**
 * 识别引擎的输入抽象。本地文件与远程 Range 两种实现，
 * 引擎只吃条目清单 + 按需取条目内容（已解压）+ manifest/dex 信息。
 */
interface ApkProbe {
    /** 全部 ZIP 条目。 */
    val entries: List<ApkEntry>

    /** Manifest 包名（取不到为 null，动态规则会降级跳过）。 */
    val packageName: String?

    /** Manifest Application 类名（全限定名，取不到为 null）。 */
    val applicationClass: String?

    /** classes.dex 信息；没取到为 null。 */
    val dexInfo: DexInfo?

    /** 取条目解压后前 [maxBytes] 字节；取不到返回 null（不抛错给引擎）。 */
    suspend fun entryHead(name: String, maxBytes: Int): ByteArray?
}

/** 引擎输出（未落库的原始结论）。 */
data class HardeningVerdict(
    val status: HardeningStatus,
    val vendor: String? = null,
    val evidence: List<String> = emptyList(),
    val fakeCheckDone: Boolean = false,
)

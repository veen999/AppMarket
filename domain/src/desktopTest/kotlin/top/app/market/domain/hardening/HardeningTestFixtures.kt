package top.app.market.domain.hardening

/** 合成 ApkProbe：.so 默认给 ELF 头，可用 [heads] 覆盖（值 null = 取不到字节）。 */
class FakeProbe(
    override val entries: List<ApkEntry>,
    override val packageName: String? = "com.example.app",
    override val applicationClass: String? = "com.example.app.MyApp",
    override val dexInfo: DexInfo? = DexInfo(
        size = 1000,
        classCount = 10,
        classTypes = emptySet(),
        activityStubLike = null,
    ),
    private val heads: Map<String, ByteArray?> = emptyMap(),
) : ApkProbe {
    val requestedHeads = ArrayList<String>()

    override suspend fun entryHead(name: String, maxBytes: Int): ByteArray? {
        requestedHeads += name
        if (heads.containsKey(name)) return heads[name]
        return byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte())
    }
}

/** 造一个带 classes.dex 的探针；[files] 是其余条目全路径。 */
fun probeWith(
    files: List<String> = emptyList(),
    packageName: String? = "com.example.app",
    applicationClass: String? = "com.example.app.MyApp",
    dexInfo: DexInfo? = DexInfo(
        size = 1000,
        classCount = 10,
        classTypes = emptySet(),
        activityStubLike = null,
    ),
    dexEntrySize: Long = 1000,
    heads: Map<String, ByteArray?> = emptyMap(),
    includeDex: Boolean = true,
): FakeProbe {
    val entries = ArrayList<ApkEntry>()
    if (includeDex) entries += ApkEntry("classes.dex", size = dexEntrySize)
    entries += ApkEntry("AndroidManifest.xml", size = 500)
    for (file in files) entries += ApkEntry(file, size = 4096)
    return FakeProbe(entries, packageName, applicationClass, dexInfo, heads)
}

fun dexInfo(
    classCount: Int = 10,
    classTypes: Set<String>? = emptySet(),
    activityStubLike: Boolean? = null,
    size: Long = 1000,
    activityCheckComplete: Boolean = true,
): DexInfo = DexInfo(size, classCount, classTypes, activityStubLike, activityCheckComplete)

/** 生成 [count] 个形如 Lcom/example/C0; 的类名。 */
fun businessTypes(count: Int, prefix: String = "Lcom/example/C"): Set<String> =
    (0 until count).mapTo(HashSet()) { "$prefix$it;" }

// ---------- 小端字节写入工具 ----------

class ByteWriter {
    val bytes = ArrayList<Byte>()
    fun u8(v: Int) { bytes += v.toByte() }
    fun u16(v: Int) { u8(v); u8(v shr 8) }
    fun u32(v: Long) { u16(v.toInt()); u16((v shr 16).toInt()) }
    fun u64(v: Long) { u32(v); u32(v shr 32) }
    fun raw(b: ByteArray) { for (x in b) bytes += x }
    fun uleb(v: Int) {
        var value = v
        while (true) {
            val low = value and 0x7F
            value = value ushr 7
            if (value == 0) {
                u8(low)
                return
            }
            u8(low or 0x80)
        }
    }
    fun build(): ByteArray = ByteArray(bytes.size) { bytes[it] }
}

fun ByteArray.putU16(off: Int, v: Int) {
    this[off] = v.toByte()
    this[off + 1] = (v shr 8).toByte()
}

fun ByteArray.putU32(off: Int, v: Long) {
    putU16(off, v.toInt())
    putU16(off + 2, (v shr 16).toInt())
}

// ---------- 合成 dex ----------

data class DexMethod(
    val name: String,
    val accessFlags: Int = 0x0001,
    /** 指令单元（16 位）列表；native/抽象方法为空。 */
    val insns: List<Int> = emptyList(),
)

data class DexClass(
    val type: String,
    val superType: String = "Ljava/lang/Object;",
    val methods: List<DexMethod> = emptyList(),
)

/** 造最小合法 dex：header/string_ids/type_ids/method_ids/class_defs + 字符串/代码/class_data。 */
fun buildDex(classes: List<DexClass>): ByteArray {
    val strings = LinkedHashSet<String>()
    val types = LinkedHashSet<String>()
    for (cls in classes) {
        types += cls.type
        types += cls.superType
        for (m in cls.methods) strings += m.name
    }
    strings += types
    val stringList = strings.toList()
    val typeList = types.toList()
    val stringIndex = stringList.withIndex().associate { (i, s) -> s to i }
    val typeIndex = typeList.withIndex().associate { (i, s) -> s to i }

    // method_ids：按出现顺序编号
    val methodIds = ArrayList<String>()
    val classMethodIdx = classes.map { cls ->
        cls.methods.map { m ->
            val idx = methodIds.size
            methodIds += m.name
            idx
        }
    }

    val stringIdsOff = 112
    val typeIdsOff = stringIdsOff + stringList.size * 4
    val methodIdsOff = typeIdsOff + typeList.size * 4
    val classDefsOff = methodIdsOff + methodIds.size * 8
    var cursor = classDefsOff + classes.size * 32

    // 字符串数据
    val stringDataOff = IntArray(stringList.size)
    val stringBlobs = stringList.map { s ->
        val w = ByteWriter()
        w.uleb(s.length)
        w.raw(s.encodeToByteArray())
        w.u8(0)
        w.build()
    }
    for (i in stringBlobs.indices) {
        stringDataOff[i] = cursor
        cursor += stringBlobs[i].size
    }

    // code_item（在 class_data 之前，class_data 里的 codeOff 才好算）
    val codeOffs = classes.map { cls ->
        cls.methods.map { m ->
            if (m.insns.isEmpty()) {
                0
            } else {
                val off = cursor
                cursor += 16 + m.insns.size * 2
                off
            }
        }
    }

    // class_data
    val classDataOffs = IntArray(classes.size)
    val classDataBlobs = classes.mapIndexed { ci, cls ->
        if (cls.methods.isEmpty()) {
            classDataOffs[ci] = 0
            ByteArray(0)
        } else {
            classDataOffs[ci] = cursor
            val w = ByteWriter()
            w.uleb(0) // static fields
            w.uleb(0) // instance fields
            w.uleb(0) // direct methods
            w.uleb(cls.methods.size) // virtual methods
            var prevIdx = 0
            val sorted = cls.methods.indices.sortedBy { classMethodIdx[ci][it] }
            for (mi in sorted) {
                val idx = classMethodIdx[ci][mi]
                w.uleb(idx - prevIdx)
                prevIdx = idx
                w.uleb(cls.methods[mi].accessFlags)
                w.uleb(codeOffs[ci][mi])
            }
            val blob = w.build()
            cursor += blob.size
            blob
        }
    }

    val out = ByteArray(cursor)
    // header
    out[0] = 'd'.code.toByte(); out[1] = 'e'.code.toByte()
    out[2] = 'x'.code.toByte(); out[3] = '\n'.code.toByte()
    out.putU32(56, stringList.size.toLong())
    out.putU32(60, stringIdsOff.toLong())
    out.putU32(64, typeList.size.toLong())
    out.putU32(68, typeIdsOff.toLong())
    out.putU32(88, methodIds.size.toLong())
    out.putU32(92, methodIdsOff.toLong())
    out.putU32(96, classes.size.toLong())
    out.putU32(100, classDefsOff.toLong())
    for (i in stringList.indices) out.putU32(stringIdsOff + i * 4, stringDataOff[i].toLong())
    for (i in typeList.indices) {
        out.putU32(typeIdsOff + i * 4, stringIndex.getValue(typeList[i]).toLong())
    }
    for (i in methodIds.indices) {
        out.putU32(methodIdsOff + i * 8 + 4, stringIndex.getValue(methodIds[i]).toLong())
    }
    for (ci in classes.indices) {
        val off = classDefsOff + ci * 32
        out.putU32(off, typeIndex.getValue(classes[ci].type).toLong())
        out.putU32(off + 8, typeIndex.getValue(classes[ci].superType).toLong())
        out.putU32(off + 24, classDataOffs[ci].toLong())
    }
    for (i in stringBlobs.indices) stringBlobs[i].copyInto(out, stringDataOff[i])
    for (ci in classes.indices) {
        for (mi in classes[ci].methods.indices) {
            val codeOff = codeOffs[ci][mi]
            if (codeOff == 0) continue
            val insns = classes[ci].methods[mi].insns
            out.putU32(codeOff + 12, insns.size.toLong())
            for (u in insns.indices) out.putU16(codeOff + 16 + u * 2, insns[u])
        }
        if (classDataBlobs[ci].isNotEmpty()) {
            classDataBlobs[ci].copyInto(out, classDataOffs[ci])
        }
    }
    return out
}

// ---------- 合成二进制 AXML ----------

/**
 * 造最小 AXML：字符串池（UTF-8 或 UTF-16）+ manifest/application 两个 start element。
 * [applicationName] 为 null 时 application 元素不带 name 属性。
 */
fun buildAxml(
    packageName: String?,
    applicationName: String?,
    utf8Pool: Boolean = true,
    rawValueMissing: Boolean = false,
): ByteArray {
    val strings = LinkedHashSet<String>()
    strings += "manifest"
    strings += "application"
    strings += "package"
    strings += "name"
    if (packageName != null) strings += packageName
    if (applicationName != null) strings += applicationName
    val stringList = strings.toList()
    fun idx(s: String) = stringList.indexOf(s)

    // 字符串池
    val poolData = ByteWriter()
    val offsets = IntArray(stringList.size)
    for (i in stringList.indices) {
        offsets[i] = poolData.bytes.size
        val s = stringList[i]
        if (utf8Pool) {
            val utf8 = s.encodeToByteArray()
            fun len(v: Int) {
                if (v < 0x80) poolData.u8(v) else {
                    poolData.u8(0x80 or (v shr 8)); poolData.u8(v)
                }
            }
            len(s.length)
            len(utf8.size)
            poolData.raw(utf8)
            poolData.u8(0)
        } else {
            if (s.length < 0x8000) {
                poolData.u16(s.length)
            } else {
                poolData.u16(0x8000 or (s.length shr 16)); poolData.u16(s.length)
            }
            for (c in s) poolData.u16(c.code)
            poolData.u16(0)
        }
    }
    val pool = ByteWriter()
    val stringsStart = 28 + stringList.size * 4
    pool.u16(0x0001); pool.u16(28)
    pool.u32((stringsStart + poolData.bytes.size).toLong())
    pool.u32(stringList.size.toLong())
    pool.u32(0) // style count
    pool.u32(if (utf8Pool) 0x100 else 0)
    pool.u32(stringsStart.toLong())
    pool.u32(0) // styles start
    for (off in offsets) pool.u32(off.toLong())
    pool.raw(poolData.build())
    while (pool.bytes.size % 4 != 0) pool.u8(0)
    // 修正池 chunk size 为含填充的实际大小
    val poolBytes = pool.build()
    poolBytes.putU32(4, poolBytes.size.toLong())

    fun element(name: String, attrs: List<Pair<String, String>>): ByteArray {
        val w = ByteWriter()
        w.u16(0x0102); w.u16(16)
        w.u32((36 + attrs.size * 20).toLong())
        w.u32(1) // line number
        w.u32(0xFFFFFFFFL) // comment
        w.u32(0xFFFFFFFFL) // ns
        w.u32(idx(name).toLong())
        w.u16(20) // attributeStart
        w.u16(20) // attributeSize
        w.u16(attrs.size)
        w.u16(0); w.u16(0); w.u16(0) // id/class/style index
        for ((attrName, value) in attrs) {
            w.u32(0xFFFFFFFFL) // ns
            w.u32(idx(attrName).toLong())
            w.u32(if (rawValueMissing) 0xFFFFFFFFL else idx(value).toLong())
            w.u16(8); w.u8(0); w.u8(0x03) // typed value: size/res0/dataType=string
            w.u32(idx(value).toLong())
        }
        return w.build()
    }

    val manifestAttrs = if (packageName != null) listOf("package" to packageName) else emptyList()
    val appAttrs = if (applicationName != null) listOf("name" to applicationName) else emptyList()
    val body = poolBytes + element("manifest", manifestAttrs) + element("application", appAttrs)

    val out = ByteWriter()
    out.u16(0x0003); out.u16(8)
    out.u32((8 + body.size).toLong())
    out.raw(body)
    return out.build()
}

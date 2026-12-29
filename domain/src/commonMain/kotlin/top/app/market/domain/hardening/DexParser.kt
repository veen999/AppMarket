package top.app.market.domain.hardening

/**
 * 最小 dex 解析：类清单、父类链、Activity 子类 on* 方法形态（伪检）。
 * 只读 classes.dex，与 MT 一致。字节不完整时只给类数，其余为 null，
 * 且 [DexInfo.activityCheckComplete]=false，伪检据此不判伪。
 */
object DexParser {

    private const val ACC_NATIVE = 0x0100

    fun parse(bytes: ByteArray, entrySize: Long = bytes.size.toLong()): DexInfo {
        if (bytes.size < 112 ||
            bytes[0] != 'd'.code.toByte() || bytes[1] != 'e'.code.toByte() ||
            bytes[2] != 'x'.code.toByte() || bytes[3] != '\n'.code.toByte()
        ) {
            return DexInfo(size = entrySize, activityCheckComplete = false)
        }
        val stringIdsSize = readInt(bytes, 56)
        val stringIdsOff = readInt(bytes, 60)
        val typeIdsSize = readInt(bytes, 64)
        val typeIdsOff = readInt(bytes, 68)
        val methodIdsSize = readInt(bytes, 88)
        val methodIdsOff = readInt(bytes, 92)
        val classDefsSize = readInt(bytes, 96)
        val classDefsOff = readInt(bytes, 100)
        if (classDefsSize < 0 || stringIdsSize < 0 || typeIdsSize < 0 || methodIdsSize < 0) {
            return DexInfo(size = entrySize, activityCheckComplete = false)
        }
        // 字节不够覆盖 class_defs/string_ids/type_ids 时只报类数（远程只取了 dex 头的情形）。
        // 用 Long 算偏移，防恶意 size 把 Int 乘法溢出绕过边界检查。
        fun truncated(off: Int, count: Int, itemSize: Int): Boolean =
            count > 0 && (off < 0 || off.toLong() + count.toLong() * itemSize > bytes.size)
        if (truncated(classDefsOff, classDefsSize, 32) ||
            truncated(stringIdsOff, stringIdsSize, 4) ||
            truncated(typeIdsOff, typeIdsSize, 4)
        ) {
            return DexInfo(
                size = entrySize,
                classCount = classDefsSize,
                activityCheckComplete = false,
            )
        }
        val methodIdsTruncated = truncated(methodIdsOff, methodIdsSize, 8)

        val strings = ArrayList<String>(stringIdsSize)
        for (i in 0 until stringIdsSize) {
            val off = readInt(bytes, stringIdsOff + i * 4)
            strings += readDexString(bytes, off)
        }
        fun typeName(typeIdx: Int): String {
            if (typeIdx !in 0 until typeIdsSize) return ""
            val descriptorIdx = readInt(bytes, typeIdsOff + typeIdx * 4)
            return strings.getOrElse(descriptorIdx) { "" }
        }
        fun methodName(methodIdx: Int): String {
            if (methodIdsTruncated || methodIdx !in 0 until methodIdsSize) return ""
            val off = methodIdsOff + methodIdx * 8
            return strings.getOrElse(readInt(bytes, off + 4)) { "" }
        }

        data class ClassDef(
            val type: String,
            val superType: String,
            val classDataOff: Int,
        )

        val defs = ArrayList<ClassDef>(classDefsSize)
        for (i in 0 until classDefsSize) {
            val off = classDefsOff + i * 32
            val classIdx = readInt(bytes, off)
            val superIdx = readInt(bytes, off + 8)
            val classDataOff = readInt(bytes, off + 24)
            defs += ClassDef(
                type = typeName(classIdx),
                superType = if (superIdx == -1) "" else typeName(superIdx),
                classDataOff = classDataOff,
            )
        }
        val classTypes = defs.mapTo(HashSet()) { it.type }
        val superOf = defs.associate { it.type to it.superType }

        fun isActivitySubclass(type: String): Boolean {
            var current = type
            val visited = HashSet<String>()
            while (current.isNotEmpty() && visited.add(current)) {
                if (current == "Landroid/app/Activity;") return true
                current = superOf[current] ?: return false
            }
            return false
        }

        var activityStubLike: Boolean? = null
        var activityCheckComplete = !methodIdsTruncated
        for (def in defs) {
            if (!isActivitySubclass(def.type)) continue
            if (def.classDataOff == 0) continue
            val verdict = activityOnMethodsVerdict(bytes, def.classDataOff, ::methodName)
            if (!verdict.complete) activityCheckComplete = false
            when (verdict.stubLike) {
                true -> {
                    activityStubLike = true
                    break
                }
                false -> activityStubLike = false
                null -> Unit
            }
        }

        return DexInfo(
            size = entrySize,
            classCount = classDefsSize,
            classTypes = classTypes,
            activityStubLike = activityStubLike,
            activityCheckComplete = activityCheckComplete,
        )
    }

    private data class OnMethodsVerdict(val stubLike: Boolean?, val complete: Boolean)

    /**
     * 单个 Activity 子类的 on* 方法判定（MT 逻辑）：
     * on* 方法以 native 为主，或方法体以单一桩指令为主
     * （某 opcode >5 条且其它指令 ≤2 条的方法占多数）→ 壳形态。
     * 没有 on* 方法返回 stubLike=null；字节截断时 complete=false。
     */
    private fun activityOnMethodsVerdict(
        bytes: ByteArray,
        classDataOff: Int,
        methodName: (Int) -> String,
    ): OnMethodsVerdict {
        if (classDataOff !in bytes.indices) return OnMethodsVerdict(null, complete = false)
        var pos = classDataOff
        var exhausted = false
        fun uleb(): Int {
            var result = 0
            var shift = 0
            while (true) {
                if (pos >= bytes.size) {
                    exhausted = true
                    return result
                }
                val b = bytes[pos++].toInt() and 0xFF
                result = result or ((b and 0x7F) shl shift)
                if (b and 0x80 == 0) break
                shift += 7
                if (shift > 28) break
            }
            return result
        }
        val staticFields = uleb()
        val instanceFields = uleb()
        val directMethods = uleb()
        val virtualMethods = uleb()
        // 每项至少占 2~3 字节，计数超过字节数必是畸形/截断，防空转
        if (exhausted ||
            staticFields.toLong() + instanceFields > bytes.size ||
            directMethods.toLong() + virtualMethods > bytes.size
        ) {
            return OnMethodsVerdict(null, complete = false)
        }
        repeat(staticFields + instanceFields) { uleb(); uleb() }
        if (exhausted) return OnMethodsVerdict(null, complete = false)

        var onTotal = 0
        var onNative = 0
        var onOpcodeStub = 0
        var complete = true
        var methodIdx = 0
        repeat(directMethods + virtualMethods) { index ->
            if (index == directMethods) methodIdx = 0
            methodIdx += uleb()
            val accessFlags = uleb()
            val codeOff = uleb()
            if (exhausted) {
                complete = false
                return@repeat
            }
            val name = methodName(methodIdx)
            if (!name.startsWith("on")) return@repeat
            onTotal++
            when {
                accessFlags and ACC_NATIVE != 0 -> onNative++
                codeOff > 0 -> {
                    val stub = isOpcodeStub(bytes, codeOff)
                    if (stub == null) complete = false else if (stub) onOpcodeStub++
                }
                // 抽象方法（无 code）：计入总数、不算桩
            }
        }
        if (onTotal == 0) return OnMethodsVerdict(null, complete)
        val stubLike = onNative * 2 > onTotal || onOpcodeStub * 2 > onTotal
        return OnMethodsVerdict(stubLike, complete)
    }

    /**
     * 方法体是否单一桩指令形态：某 opcode 出现 >5 次且其它指令 ≤2 条。
     * 按指令宽度逐条跳（操作数半字不算指令）；字节截断/畸形返回 null。
     */
    private fun isOpcodeStub(bytes: ByteArray, codeOff: Int): Boolean? {
        if (codeOff < 0 || codeOff + 16 > bytes.size) return null
        val insnsSize = readInt(bytes, codeOff + 12)
        if (insnsSize < 0) return null
        val start = codeOff + 16
        if (start.toLong() + insnsSize.toLong() * 2 > bytes.size) return null
        val counts = IntArray(256)
        var total = 0
        var unit = 0
        while (unit < insnsSize) {
            val first = readShort(bytes, start + unit * 2)
            val opcode = first and 0xFF
            val width = instructionWidth(bytes, start, unit, insnsSize, first) ?: return null
            if (width <= 0 || unit + width > insnsSize) return null
            counts[opcode]++
            total++
            unit += width
        }
        val dominant = counts.max()
        return dominant > 5 && total - dominant <= 2
    }

    /** 一条指令占几个 16 位单元；payload 伪指令按其头部算，畸形返回 null。 */
    private fun instructionWidth(
        bytes: ByteArray,
        insnsStart: Int,
        unit: Int,
        insnsSize: Int,
        first: Int,
    ): Int? {
        val opcode = first and 0xFF
        if (opcode == 0x00) {
            return when (first shr 8) {
                0x00 -> 1 // nop
                0x01 -> { // packed-switch payload: ident,size,first_key,targets[]
                    if (unit + 2 > insnsSize) null
                    else 4 + 2 * readShort(bytes, insnsStart + (unit + 1) * 2)
                }
                0x02 -> { // sparse-switch payload: ident,size,keys[],targets[]
                    if (unit + 2 > insnsSize) null
                    else 2 + 4 * readShort(bytes, insnsStart + (unit + 1) * 2)
                }
                0x03 -> { // fill-array-data payload: ident,width,size(u32),data
                    if (unit + 4 > insnsSize) {
                        null
                    } else {
                        val elementWidth = readShort(bytes, insnsStart + (unit + 1) * 2)
                        val size = readInt(bytes, insnsStart + (unit + 2) * 2)
                        if (size < 0) null
                        else 4 + ((size.toLong() * elementWidth + 1) / 2).toInt()
                    }
                }
                else -> 1
            }
        }
        return OpcodeWidths[opcode]
    }

    private fun readDexString(bytes: ByteArray, off: Int): String {
        if (off !in bytes.indices) return ""
        var pos = off
        // uleb128 utf16 长度，跳过
        while (pos < bytes.size) {
            val b = bytes[pos++].toInt() and 0xFF
            if (b and 0x80 == 0) break
        }
        var end = pos
        while (end < bytes.size && bytes[end] != 0.toByte()) end++
        return decodeMutf8(bytes, pos, end)
    }

    /** dex 字符串是 MUTF-8（补充字符拆代理对编码），手写解码避免严格 UTF-8 解码抛错。 */
    private fun decodeMutf8(bytes: ByteArray, start: Int, end: Int): String {
        val chars = StringBuilder(end - start)
        var i = start
        while (i < end) {
            val b0 = bytes[i].toInt() and 0xFF
            when {
                b0 < 0x80 -> {
                    chars.append(b0.toChar())
                    i++
                }
                b0 and 0xE0 == 0xC0 && i + 1 < end -> {
                    val b1 = bytes[i + 1].toInt() and 0x3F
                    chars.append((((b0 and 0x1F) shl 6) or b1).toChar())
                    i += 2
                }
                b0 and 0xF0 == 0xE0 && i + 2 < end -> {
                    val b1 = bytes[i + 1].toInt() and 0x3F
                    val b2 = bytes[i + 2].toInt() and 0x3F
                    chars.append((((b0 and 0x0F) shl 12) or (b1 shl 6) or b2).toChar())
                    i += 3
                }
                else -> return ""
            }
        }
        return chars.toString()
    }

    private fun readShort(b: ByteArray, off: Int): Int {
        if (off < 0 || off + 2 > b.size) return 0
        return (b[off].toInt() and 0xFF) or ((b[off + 1].toInt() and 0xFF) shl 8)
    }

    private fun readInt(b: ByteArray, off: Int): Int {
        if (off < 0 || off + 4 > b.size) return -1
        return (b[off].toInt() and 0xFF) or
            ((b[off + 1].toInt() and 0xFF) shl 8) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or
            ((b[off + 3].toInt() and 0xFF) shl 24)
    }

    /** dex 指令宽度表（16 位单元数），未用 opcode 按 1 处理。 */
    private val OpcodeWidths: IntArray = IntArray(256) { 1 }.apply {
        fun range(from: Int, to: Int, width: Int) {
            for (op in from..to) this[op] = width
        }
        this[0x02] = 2; this[0x05] = 2; this[0x08] = 2 // move*/from16
        this[0x03] = 3; this[0x06] = 3; this[0x09] = 3 // move*/16
        this[0x13] = 2 // const/16
        this[0x14] = 3 // const
        this[0x15] = 2 // const/high16
        this[0x16] = 2 // const-wide/16
        this[0x17] = 3 // const-wide/32
        this[0x18] = 5 // const-wide
        this[0x19] = 2 // const-wide/high16
        this[0x1A] = 2 // const-string
        this[0x1B] = 3 // const-string/jumbo
        this[0x1C] = 2 // const-class
        this[0x1F] = 2 // check-cast
        this[0x20] = 2 // instance-of
        this[0x22] = 2 // new-instance
        this[0x23] = 2 // new-array
        range(0x24, 0x26, 3) // filled-new-array[/range], fill-array-data
        this[0x29] = 2 // goto/16
        this[0x2A] = 3 // goto/32
        this[0x2B] = 3 // packed-switch
        this[0x2C] = 3 // sparse-switch
        range(0x2D, 0x3D, 2) // cmp*, if-test, if-testz
        range(0x44, 0x6D, 2) // aget/aput, iget/iput, sget/sput
        range(0x6E, 0x72, 3) // invoke-*
        range(0x74, 0x78, 3) // invoke-*/range
        range(0x90, 0xAF, 2) // binop
        range(0xD0, 0xE2, 2) // binop/lit16, binop/lit8
        this[0xFA] = 4 // invoke-polymorphic
        this[0xFB] = 4 // invoke-polymorphic/range
        this[0xFC] = 3 // invoke-custom
        this[0xFD] = 3 // invoke-custom/range
        this[0xFE] = 2 // const-method-handle
        this[0xFF] = 2 // const-method-type
    }
}

package top.app.market.domain.hardening

/**
 * ZIP 中央目录解析（纯字节逻辑，本地/远程共用）。
 * 远程扫描靠它只取文件尾部就拿到全部条目名，不下整包。
 */
object ZipCentralDirectory {

    data class EndOfCentralDirectory(
        val entryCount: Long,
        val centralDirectorySize: Long,
        val centralDirectoryOffset: Long,
        /** EOCD 记录在文件中的绝对偏移。 */
        val eocdOffset: Long,
    )

    private const val EOCD_SIGNATURE = 0x06054b50
    private const val EOCD64_SIGNATURE = 0x06064b50
    private const val EOCD64_LOCATOR_SIGNATURE = 0x07064b50
    private const val CENTRAL_SIGNATURE = 0x02014b50
    const val LOCAL_HEADER_SIGNATURE = 0x04034b50

    /**
     * 在文件尾部字节里定位 EOCD。[tail] 是文件最后 [tail].size 字节，
     * [fileSize] 是文件总长。支持 ZIP64（EOCD 字段为 0xFFFF/0xFFFFFFFF 时
     * 需调用方再取 ZIP64 EOCD，见 [parseZip64End]）。
     * 返回 null 表示尾部里没有合法 EOCD（注释过长或不是 ZIP）。
     */
    fun locateEnd(tail: ByteArray, fileSize: Long): EndOfCentralDirectory? {
        if (tail.size < 22 || fileSize < tail.size) return null
        val tailStart = fileSize - tail.size
        // 从后往前找签名，且注释长度须与剩余字节严丝合缝，避免误认注释/文件内容里的签名
        for (i in tail.size - 22 downTo 0) {
            if (readInt(tail, i) != EOCD_SIGNATURE) continue
            val commentLength = readShort(tail, i + 20)
            if (i + 22 + commentLength != tail.size) continue
            val count = readShort(tail, i + 10).toLong()
            val cdSize = readInt(tail, i + 12).toLong() and 0xFFFFFFFFL
            val cdOffset = readInt(tail, i + 16).toLong() and 0xFFFFFFFFL
            val eocdOffset = tailStart + i
            // 中央目录必须落在 EOCD 之前（ZIP64 占位值除外，ZIP64 记录夹在两者之间也允许）；
            // 注释里伪造的签名其 cd 字段多半过不了这关
            if (cdOffset != 0xFFFFFFFFL && cdSize != 0xFFFFFFFFL &&
                cdOffset + cdSize > eocdOffset
            ) {
                continue
            }
            return EndOfCentralDirectory(count, cdSize, cdOffset, eocdOffset)
        }
        return null
    }

    fun EndOfCentralDirectory.needsZip64(): Boolean =
        entryCount == 0xFFFFL || centralDirectorySize == 0xFFFFFFFFL ||
            centralDirectoryOffset == 0xFFFFFFFFL

    /**
     * 解析 ZIP64 EOCD 记录（56 字节起）。调用方先取 EOCD 前 20 字节的 locator
     * 拿到 ZIP64 EOCD 偏移（[zip64EndOffset]），再取该处字节传入。
     */
    fun parseZip64End(bytes: ByteArray, eocdOffset: Long): EndOfCentralDirectory? {
        if (bytes.size < 56 || readInt(bytes, 0) != EOCD64_SIGNATURE) return null
        val count = readLong(bytes, 32)
        val cdSize = readLong(bytes, 40)
        val cdOffset = readLong(bytes, 48)
        return EndOfCentralDirectory(count, cdSize, cdOffset, eocdOffset)
    }

    /** 从 EOCD 前 20 字节 locator 里取 ZIP64 EOCD 的绝对偏移，取不到返回 -1。 */
    fun zip64EndOffset(locator: ByteArray): Long {
        if (locator.size < 20 || readInt(locator, 0) != EOCD64_LOCATOR_SIGNATURE) return -1L
        return readLong(locator, 8)
    }

    /** 解析中央目录字节为条目清单。畸形处截断返回已解析部分。 */
    fun parseEntries(cd: ByteArray): List<ApkEntry> {
        val entries = ArrayList<ApkEntry>()
        var p = 0
        while (p + 46 <= cd.size && readInt(cd, p) == CENTRAL_SIGNATURE) {
            val method = readShort(cd, p + 10)
            var compressedSize = readInt(cd, p + 20).toLong() and 0xFFFFFFFFL
            var size = readInt(cd, p + 24).toLong() and 0xFFFFFFFFL
            val nameLength = readShort(cd, p + 28)
            val extraLength = readShort(cd, p + 30)
            val commentLength = readShort(cd, p + 32)
            var localHeaderOffset = readInt(cd, p + 42).toLong() and 0xFFFFFFFFL
            val nameStart = p + 46
            if (nameStart + nameLength > cd.size) break
            val name = decodeNameLossy(cd, nameStart, nameStart + nameLength)
            // ZIP64 extra field (0x0001)：按 size/compressed/offset 顺序补 0xFFFFFFFF 占位
            val extraStart = nameStart + nameLength
            if (extraStart + extraLength <= cd.size &&
                (size == 0xFFFFFFFFL || compressedSize == 0xFFFFFFFFL ||
                    localHeaderOffset == 0xFFFFFFFFL)
            ) {
                var e = extraStart
                val extraEnd = extraStart + extraLength
                while (e + 4 <= extraEnd) {
                    val tag = readShort(cd, e)
                    val len = readShort(cd, e + 2)
                    if (tag == 0x0001) {
                        var q = e + 4
                        if (size == 0xFFFFFFFFL && q + 8 <= extraEnd) { size = readLong(cd, q); q += 8 }
                        if (compressedSize == 0xFFFFFFFFL && q + 8 <= extraEnd) {
                            compressedSize = readLong(cd, q); q += 8
                        }
                        if (localHeaderOffset == 0xFFFFFFFFL && q + 8 <= extraEnd) {
                            localHeaderOffset = readLong(cd, q)
                        }
                        break
                    }
                    e += 4 + len
                }
            }
            entries += ApkEntry(
                name = name,
                size = size,
                compressedSize = compressedSize,
                method = method,
                localHeaderOffset = localHeaderOffset,
            )
            p = nameStart + nameLength + extraLength + commentLength
        }
        return entries
    }

    /**
     * 解析本地文件头，返回条目数据在文件中的绝对偏移；畸形返回 -1。
     * [header] 须是 localHeaderOffset 处至少 30 字节。
     */
    fun entryDataOffset(header: ByteArray, localHeaderOffset: Long): Long {
        if (header.size < 30 || readInt(header, 0) != LOCAL_HEADER_SIGNATURE) return -1L
        val nameLength = readShort(header, 26)
        val extraLength = readShort(header, 28)
        return localHeaderOffset + 30 + nameLength + extraLength
    }

    /**
     * 条目名容错 UTF-8 解码：非法字节用 U+FFFD 占位，不抛错
     * （个别 APK 条目名是 GBK 等非 UTF-8 编码，候选特征名都是 ASCII，不受影响）。
     */
    private fun decodeNameLossy(bytes: ByteArray, start: Int, end: Int): String {
        val chars = StringBuilder(end - start)
        var i = start
        while (i < end) {
            val b0 = bytes[i].toInt() and 0xFF
            when {
                b0 < 0x80 -> {
                    chars.append(b0.toChar()); i++
                }
                b0 and 0xE0 == 0xC0 && i + 1 < end && isContinuation(bytes[i + 1]) -> {
                    chars.append(
                        (((b0 and 0x1F) shl 6) or (bytes[i + 1].toInt() and 0x3F)).toChar(),
                    )
                    i += 2
                }
                b0 and 0xF0 == 0xE0 && i + 2 < end &&
                    isContinuation(bytes[i + 1]) && isContinuation(bytes[i + 2]) -> {
                    chars.append(
                        (((b0 and 0x0F) shl 12) or
                            ((bytes[i + 1].toInt() and 0x3F) shl 6) or
                            (bytes[i + 2].toInt() and 0x3F)).toChar(),
                    )
                    i += 3
                }
                b0 and 0xF8 == 0xF0 && i + 3 < end &&
                    isContinuation(bytes[i + 1]) && isContinuation(bytes[i + 2]) &&
                    isContinuation(bytes[i + 3]) -> {
                    val codePoint = ((b0 and 0x07) shl 18) or
                        ((bytes[i + 1].toInt() and 0x3F) shl 12) or
                        ((bytes[i + 2].toInt() and 0x3F) shl 6) or
                        (bytes[i + 3].toInt() and 0x3F)
                    if (codePoint in 0x10000..0x10FFFF) {
                        val v = codePoint - 0x10000
                        chars.append((0xD800 + (v shr 10)).toChar())
                        chars.append((0xDC00 + (v and 0x3FF)).toChar())
                    } else {
                        chars.append('�')
                    }
                    i += 4
                }
                else -> {
                    chars.append('�'); i++
                }
            }
        }
        return chars.toString()
    }

    private fun isContinuation(b: Byte): Boolean = b.toInt() and 0xC0 == 0x80

    internal fun readShort(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xFF) or ((b[off + 1].toInt() and 0xFF) shl 8)

    internal fun readInt(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xFF) or
            ((b[off + 1].toInt() and 0xFF) shl 8) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or
            ((b[off + 3].toInt() and 0xFF) shl 24)

    internal fun readLong(b: ByteArray, off: Int): Long {
        var v = 0L
        for (i in 7 downTo 0) v = (v shl 8) or (b[off + i].toLong() and 0xFF)
        return v
    }
}

package top.app.market.domain.hardening

/**
 * 最小二进制 AndroidManifest.xml 解析：只取 package 与 application 的 android:name
 * （动态加固规则要用）。解析失败返回空结果，不抛错。
 */
object AxmlParser {

    data class ManifestInfo(
        val packageName: String? = null,
        val applicationClass: String? = null,
    )

    fun parse(bytes: ByteArray): ManifestInfo {
        if (bytes.size < 8 || readShort(bytes, 0) != 0x0003) return ManifestInfo()
        var strings: List<String> = emptyList()
        var packageName: String? = null
        var applicationClass: String? = null

        var pos = readShort(bytes, 2)
        if (pos < 8) pos = 8
        while (pos + 8 <= bytes.size) {
            val type = readShort(bytes, pos)
            val chunkSize = readInt(bytes, pos + 4)
            if (chunkSize < 8 || pos.toLong() + chunkSize > bytes.size) break
            when (type) {
                0x0001 -> strings = parseStringPool(bytes, pos)
                0x0102 -> { // start element
                    val nameIdx = readInt(bytes, pos + 20)
                    val elementName = strings.getOrElse(nameIdx) { "" }
                    if (elementName == "manifest" || elementName == "application") {
                        val attrStart = readShort(bytes, pos + 24)
                        val attrSize = readShort(bytes, pos + 26)
                        val attrCount = readShort(bytes, pos + 28)
                        var attrPos = pos + 16 + attrStart
                        repeat(attrCount) {
                            if (attrPos + 20 <= bytes.size) {
                                val attrName = strings.getOrElse(readInt(bytes, attrPos + 4)) { "" }
                                val rawValue = readInt(bytes, attrPos + 8)
                                val dataType = bytes[attrPos + 15].toInt() and 0xFF
                                val data = readInt(bytes, attrPos + 16)
                                val value = when {
                                    rawValue != -1 -> strings.getOrNull(rawValue)
                                    dataType == 0x03 -> strings.getOrNull(data)
                                    else -> null
                                }
                                if (elementName == "manifest" && attrName == "package" &&
                                    packageName == null
                                ) {
                                    packageName = value?.takeIf { it.isNotBlank() }
                                }
                                if (elementName == "application" && attrName == "name" &&
                                    applicationClass == null
                                ) {
                                    applicationClass = value?.takeIf { it.isNotBlank() }
                                }
                            }
                            attrPos += if (attrSize > 0) attrSize else 20
                        }
                    }
                }
            }
            pos += chunkSize
        }

        val pkg = packageName
        val app = applicationClass?.let { raw ->
            when {
                raw.startsWith(".") && pkg != null -> pkg + raw
                '.' !in raw && pkg != null -> "$pkg.$raw"
                else -> raw
            }
        }
        return ManifestInfo(pkg, app)
    }

    private fun parseStringPool(bytes: ByteArray, pos: Int): List<String> {
        if (pos + 28 > bytes.size) return emptyList()
        val stringCount = readInt(bytes, pos + 8)
        val flags = readInt(bytes, pos + 16)
        val stringsStart = readInt(bytes, pos + 20)
        val utf8 = flags and 0x100 != 0
        if (stringCount < 0 || stringCount > 1_000_000) return emptyList()
        val result = ArrayList<String>(stringCount)
        for (i in 0 until stringCount) {
            val offsetPos = pos + 28 + i * 4
            if (offsetPos + 4 > bytes.size) break
            val strPos = pos + stringsStart + readInt(bytes, offsetPos)
            result += if (utf8) readUtf8String(bytes, strPos) else readUtf16String(bytes, strPos)
        }
        return result
    }

    private fun readUtf8String(bytes: ByteArray, pos: Int): String {
        var p = pos
        // utf16 长度 + utf8 长度，各为 1~2 字节变长
        repeat(2) {
            if (p >= bytes.size) return ""
            val first = bytes[p++].toInt() and 0xFF
            if (first and 0x80 != 0) p++
        }
        var end = p
        while (end < bytes.size && bytes[end] != 0.toByte()) end++
        return decodeMutf8(bytes, p, end)
    }

    /** 字符串池 UTF-8 是 MUTF-8 变体，手写解码避免严格 UTF-8 解码抛错；非法序列返回空串。 */
    private fun decodeMutf8(bytes: ByteArray, start: Int, end: Int): String {
        val chars = StringBuilder(end - start)
        var i = start
        while (i < end) {
            val b0 = bytes[i].toInt() and 0xFF
            when {
                b0 < 0x80 -> {
                    chars.append(b0.toChar()); i++
                }
                b0 and 0xE0 == 0xC0 && i + 1 < end -> {
                    chars.append(
                        (((b0 and 0x1F) shl 6) or (bytes[i + 1].toInt() and 0x3F)).toChar(),
                    )
                    i += 2
                }
                b0 and 0xF0 == 0xE0 && i + 2 < end -> {
                    chars.append(
                        (((b0 and 0x0F) shl 12) or
                            ((bytes[i + 1].toInt() and 0x3F) shl 6) or
                            (bytes[i + 2].toInt() and 0x3F)).toChar(),
                    )
                    i += 3
                }
                else -> return ""
            }
        }
        return chars.toString()
    }

    private fun readUtf16String(bytes: ByteArray, pos: Int): String {
        if (pos + 2 > bytes.size) return ""
        var p = pos
        var length = readShort(bytes, p); p += 2
        if (length and 0x8000 != 0) {
            length = ((length and 0x7FFF) shl 16) or readShort(bytes, p); p += 2
        }
        if (length < 0 || p.toLong() + length.toLong() * 2 > bytes.size) return ""
        val chars = CharArray(length)
        for (i in 0 until length) chars[i] = readShort(bytes, p + i * 2).toChar()
        return chars.concatToString()
    }

    private fun readShort(b: ByteArray, off: Int): Int {
        if (off < 0 || off + 2 > b.size) return -1
        return (b[off].toInt() and 0xFF) or ((b[off + 1].toInt() and 0xFF) shl 8)
    }

    private fun readInt(b: ByteArray, off: Int): Int {
        if (off < 0 || off + 4 > b.size) return -1
        return (b[off].toInt() and 0xFF) or
            ((b[off + 1].toInt() and 0xFF) shl 8) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or
            ((b[off + 3].toInt() and 0xFF) shl 24)
    }
}

package top.app.market.domain.hardening

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ZipCentralDirectoryTest {

    private fun centralEntry(
        name: String,
        method: Int = 8,
        compressedSize: Long = 100,
        size: Long = 200,
        localHeaderOffset: Long = 0,
        extra: ByteArray = ByteArray(0),
        comment: ByteArray = ByteArray(0),
        rawName: ByteArray? = null,
    ): ByteArray {
        val nameBytes = rawName ?: name.encodeToByteArray()
        val w = ByteWriter()
        w.u32(0x02014b50)
        w.u16(20); w.u16(20); w.u16(0x800) // version made/needed, UTF-8 flag
        w.u16(method)
        w.u16(0); w.u16(0) // time/date
        w.u32(0) // crc
        w.u32(compressedSize)
        w.u32(size)
        w.u16(nameBytes.size)
        w.u16(extra.size)
        w.u16(comment.size)
        w.u16(0); w.u16(0) // disk start, internal attrs
        w.u32(0) // external attrs
        w.u32(localHeaderOffset)
        w.raw(nameBytes)
        w.raw(extra)
        w.raw(comment)
        return w.build()
    }

    private fun eocd(
        count: Int,
        cdSize: Long,
        cdOffset: Long,
        comment: ByteArray = ByteArray(0),
    ): ByteArray {
        val w = ByteWriter()
        w.u32(0x06054b50)
        w.u16(0); w.u16(0)
        w.u16(count); w.u16(count)
        w.u32(cdSize)
        w.u32(cdOffset)
        w.u16(comment.size)
        w.raw(comment)
        return w.build()
    }

    @Test
    fun locateEndWithoutAndWithComment() {
        val cd = centralEntry("classes.dex") + centralEntry("lib/arm64-v8a/libshell.so")
        val file = ByteArray(1000) + cd + eocd(2, cd.size.toLong(), 1000)
        val end = ZipCentralDirectory.locateEnd(file, file.size.toLong())
        assertEquals(2L, end?.entryCount)
        assertEquals(cd.size.toLong(), end?.centralDirectorySize)
        assertEquals(1000L, end?.centralDirectoryOffset)
        assertEquals((1000 + cd.size).toLong(), end?.eocdOffset)

        // 带注释：只给尾部字节也能定位
        val commented = ByteArray(500) + cd +
            eocd(2, cd.size.toLong(), 500, "hello comment".encodeToByteArray())
        val tail = commented.copyOfRange(commented.size - 200, commented.size)
        val end2 = ZipCentralDirectory.locateEnd(tail, commented.size.toLong())
        assertEquals(500L, end2?.centralDirectoryOffset)
        assertEquals(2L, end2?.entryCount)
    }

    @Test
    fun locateEndRejectsFakeSignatureInComment() {
        val cd = centralEntry("classes.dex")
        // 注释尾部伪造一个 EOCD（注释长度自洽但 cd 偏移指向文件外）
        val fake = eocd(99, 12345, 999999)
        val file = ByteArray(100) + cd + eocd(1, cd.size.toLong(), 100, fake)
        val end = ZipCentralDirectory.locateEnd(file, file.size.toLong())
        assertEquals(1L, end?.entryCount)
        assertEquals(100L, end?.centralDirectoryOffset)
    }

    @Test
    fun locateEndInvalid() {
        assertNull(ZipCentralDirectory.locateEnd(ByteArray(10), 10))
        assertNull(ZipCentralDirectory.locateEnd(ByteArray(100), 100))
        // fileSize 小于 tail 长度是调用方错误
        val cd = centralEntry("classes.dex")
        val file = cd + eocd(1, cd.size.toLong(), 0)
        assertNull(ZipCentralDirectory.locateEnd(file, 10))
        // 注释长度与剩余字节对不上
        val bad = ByteArray(50) + cd + eocd(1, cd.size.toLong(), 50, "abc".encodeToByteArray()) +
            byteArrayOf(1, 2, 3)
        assertNull(ZipCentralDirectory.locateEnd(bad, bad.size.toLong()))
    }

    @Test
    fun zip64EndAndLocator() {
        val cd = centralEntry("classes.dex")
        // 普通 EOCD 字段全占位 -> needsZip64
        val placeholder = ByteArray(200) + cd +
            eocd(0xFFFF, 0xFFFFFFFFL, 0xFFFFFFFFL)
        val end = ZipCentralDirectory.locateEnd(placeholder, placeholder.size.toLong())
        assertNotNull(end)
        assertTrue(with(ZipCentralDirectory) { end.needsZip64() })

        // locator: 签名 + disk + zip64 eocd 偏移 + 总 disk 数
        val locator = ByteWriter().apply {
            u32(0x07064b50); u32(0); u64(123456); u32(1)
        }.build()
        assertEquals(123456L, ZipCentralDirectory.zip64EndOffset(locator))
        assertEquals(-1L, ZipCentralDirectory.zip64EndOffset(ByteArray(20)))

        // ZIP64 EOCD
        val zip64 = ByteWriter().apply {
            u32(0x06064b50)
            u64(44) // record size - 12
            u16(45); u16(45)
            u32(0); u32(0)
            u64(70000) // entries this disk
            u64(70000) // total entries
            u64(5_000_000) // cd size
            u64(9_000_000_000) // cd offset
        }.build()
        val parsed = ZipCentralDirectory.parseZip64End(zip64, 999)
        assertEquals(70000L, parsed?.entryCount)
        assertEquals(5_000_000L, parsed?.centralDirectorySize)
        assertEquals(9_000_000_000L, parsed?.centralDirectoryOffset)
        assertEquals(999L, parsed?.eocdOffset)
        assertNull(ZipCentralDirectory.parseZip64End(ByteArray(56), 0))
    }

    @Test
    fun parseEntriesBasicAndZip64Extra() {
        val zip64Extra = ByteWriter().apply {
            u16(0x0001); u16(24)
            u64(6_000_000_000) // size
            u64(5_000_000_000) // compressed size
            u64(7_000_000_000) // local header offset
        }.build()
        val cd = centralEntry(
            "classes.dex", method = 8, compressedSize = 111, size = 222, localHeaderOffset = 333,
        ) + centralEntry(
            "lib/arm64-v8a/libbig.so",
            method = 0,
            compressedSize = 0xFFFFFFFFL,
            size = 0xFFFFFFFFL,
            localHeaderOffset = 0xFFFFFFFFL,
            extra = zip64Extra,
            comment = "note".encodeToByteArray(),
        ) + centralEntry("assets/config.json", method = 0, size = 10, compressedSize = 10)
        val entries = ZipCentralDirectory.parseEntries(cd)
        assertEquals(3, entries.size)
        assertEquals("classes.dex", entries[0].name)
        assertEquals(222L, entries[0].size)
        assertEquals(111L, entries[0].compressedSize)
        assertEquals(8, entries[0].method)
        assertEquals(333L, entries[0].localHeaderOffset)
        assertEquals(6_000_000_000L, entries[1].size)
        assertEquals(5_000_000_000L, entries[1].compressedSize)
        assertEquals(7_000_000_000L, entries[1].localHeaderOffset)
        assertEquals("libbig.so", entries[1].baseName)
        assertEquals("assets/config.json", entries[2].name)
    }

    @Test
    fun parseEntriesTruncatedAndNonUtf8Name() {
        val good = centralEntry("classes.dex")
        val truncated = centralEntry("lib/arm64-v8a/libshell.so").copyOf(30)
        val entries = ZipCentralDirectory.parseEntries(good + truncated)
        assertEquals(1, entries.size)
        assertEquals("classes.dex", entries[0].name)

        // 非 UTF-8 条目名不抛错，后面的条目照常解析
        val badName = centralEntry(
            "",
            rawName = byteArrayOf('a'.code.toByte(), 0xFF.toByte(), 'b'.code.toByte()),
        )
        val parsed = ZipCentralDirectory.parseEntries(badName + good)
        assertEquals(2, parsed.size)
        assertEquals("classes.dex", parsed[1].name)
    }

    @Test
    fun entryDataOffset() {
        val header = ByteWriter().apply {
            u32(0x04034b50)
            u16(20); u16(0); u16(8)
            u16(0); u16(0)
            u32(0); u32(100); u32(200)
            u16(11) // name length "classes.dex"
            u16(4) // extra length
        }.build()
        assertEquals(1000L + 30 + 11 + 4, ZipCentralDirectory.entryDataOffset(header, 1000))
        assertEquals(-1L, ZipCentralDirectory.entryDataOffset(ByteArray(30), 0))
        assertEquals(-1L, ZipCentralDirectory.entryDataOffset(ByteArray(10), 0))
    }
}

class DexParserTest {

    private val nativeOnCreate = DexMethod("onCreate", accessFlags = 0x0101)
    private val nativeOnResume = DexMethod("onResume", accessFlags = 0x0101)

    /** 业务形态 onCreate：多种 opcode，无单一主导。 */
    private fun businessOnCreate(): DexMethod {
        // const/4, move, add-int/2addr, sub-int/2addr, mul-int/2addr,
        // and-int/2addr, or-int/2addr, xor-int/2addr, shl-int/2addr, return-void
        val ops = listOf(0x12, 0x01, 0xB0, 0xB1, 0xB2, 0xB5, 0xB6, 0xB7, 0xB8, 0x0E)
        return DexMethod("onCreate", insns = ops)
    }

    @Test
    fun classListAndCount() {
        val dex = buildDex(
            listOf(
                DexClass("Lcom/example/MainActivity;", "Landroid/app/Activity;"),
                DexClass("Lcom/example/Helper;"),
                DexClass("Lcom/Proxy/Defines;"),
            ),
        )
        val info = DexParser.parse(dex)
        assertEquals(3, info.classCount)
        assertEquals(
            setOf("Lcom/example/MainActivity;", "Lcom/example/Helper;", "Lcom/Proxy/Defines;"),
            info.classTypes,
        )
        assertEquals(dex.size.toLong(), info.size)
    }

    @Test
    fun activityNativeStub() {
        val dex = buildDex(
            listOf(
                DexClass(
                    "Lcom/example/MainActivity;",
                    "Landroid/app/Activity;",
                    listOf(nativeOnCreate, nativeOnResume),
                ),
            ),
        )
        assertEquals(true, DexParser.parse(dex).activityStubLike)
    }

    @Test
    fun activityBusiness() {
        val dex = buildDex(
            listOf(
                DexClass(
                    "Lcom/example/MainActivity;",
                    "Landroid/app/Activity;",
                    listOf(businessOnCreate()),
                ),
            ),
        )
        assertEquals(false, DexParser.parse(dex).activityStubLike)
    }

    @Test
    fun activityOpcodeStub() {
        // 6 条 const/4 + return-void：主导 opcode >5、其它 ≤2
        val stub = DexMethod("onCreate", insns = List(6) { 0x12 } + listOf(0x0E))
        val dex = buildDex(
            listOf(DexClass("Lcom/example/MainActivity;", "Landroid/app/Activity;", listOf(stub))),
        )
        assertEquals(true, DexParser.parse(dex).activityStubLike)

        // 5 条不算 >5
        val notStub = DexMethod("onCreate", insns = List(5) { 0x12 } + listOf(0x0E))
        val dex2 = buildDex(
            listOf(
                DexClass("Lcom/example/MainActivity;", "Landroid/app/Activity;", listOf(notStub)),
            ),
        )
        assertEquals(false, DexParser.parse(dex2).activityStubLike)
    }

    @Test
    fun instructionWidthsSkipped() {
        // 6 条 invoke-virtual（每条 3 单元，操作数半字为 0）+ return-void。
        // 若按半字数 opcode，0x00 会占主导且其它 >2，误判业务形态。
        val insns = ArrayList<Int>()
        repeat(6) { insns += listOf(0x006E, 0, 0) }
        insns += 0x0E
        val dex = buildDex(
            listOf(
                DexClass(
                    "Lcom/example/MainActivity;",
                    "Landroid/app/Activity;",
                    listOf(DexMethod("onCreate", insns = insns)),
                ),
            ),
        )
        assertEquals(true, DexParser.parse(dex).activityStubLike)
    }

    @Test
    fun packedSwitchPayloadWidth() {
        // packed-switch payload(size=2, 共 8 单元) + 6 条 const/4 + return
        val insns = listOf(0x0100, 2, 0, 0, 1, 0, 2, 0) + List(6) { 0x12 } + listOf(0x0E)
        val dex = buildDex(
            listOf(
                DexClass(
                    "Lcom/example/MainActivity;",
                    "Landroid/app/Activity;",
                    listOf(DexMethod("onCreate", insns = insns)),
                ),
            ),
        )
        assertEquals(true, DexParser.parse(dex).activityStubLike)
    }

    @Test
    fun activityParentChain() {
        val dex = buildDex(
            listOf(
                DexClass("Lcom/example/BaseActivity;", "Landroid/app/Activity;"),
                DexClass(
                    "Lcom/example/MainActivity;",
                    "Lcom/example/BaseActivity;",
                    listOf(nativeOnCreate),
                ),
                // 非 Activity 子类的 native on* 不算
                DexClass("Lcom/example/NotActivity;", "Ljava/lang/Object;", listOf(nativeOnResume)),
            ),
        )
        assertEquals(true, DexParser.parse(dex).activityStubLike)
    }

    @Test
    fun noActivityIsNullButComplete() {
        val dex = buildDex(listOf(DexClass("Lcom/example/Helper;", methods = listOf(nativeOnCreate))))
        val info = DexParser.parse(dex)
        assertNull(info.activityStubLike)
        assertTrue(info.activityCheckComplete)
    }

    @Test
    fun truncatedDexGivesClassCountOnly() {
        val dex = buildDex(
            listOf(
                DexClass(
                    "Lcom/example/MainActivity;",
                    "Landroid/app/Activity;",
                    listOf(nativeOnCreate),
                ),
                DexClass("Lcom/example/Helper;"),
            ),
        )
        // 只给 header（远程只取 dex 头）
        val headOnly = DexParser.parse(dex.copyOf(112), entrySize = dex.size.toLong())
        assertEquals(2, headOnly.classCount)
        assertNull(headOnly.classTypes)
        assertNull(headOnly.activityStubLike)
        assertFalse(headOnly.activityCheckComplete)
        assertEquals(dex.size.toLong(), headOnly.size)

        // 截掉尾部 class_data
        val cutTail = DexParser.parse(dex.copyOf(dex.size - 2))
        assertFalse(cutTail.activityCheckComplete)
    }

    @Test
    fun invalidDex() {
        val info = DexParser.parse(ByteArray(200) { 0xFF.toByte() })
        assertEquals(-1, info.classCount)
        assertNull(info.classTypes)
        assertFalse(info.activityCheckComplete)
        assertEquals(-1, DexParser.parse(ByteArray(10)).classCount)
    }
}

class AxmlParserTest {

    @Test
    fun utf8PoolFullNames() {
        val info = AxmlParser.parse(
            buildAxml("com.example.app", "com.example.app.MyApp", utf8Pool = true),
        )
        assertEquals("com.example.app", info.packageName)
        assertEquals("com.example.app.MyApp", info.applicationClass)
    }

    @Test
    fun utf16PoolFullNames() {
        val info = AxmlParser.parse(
            buildAxml("com.example.app", "com.kiwivm.security.MultiDexApplication", utf8Pool = false),
        )
        assertEquals("com.example.app", info.packageName)
        assertEquals("com.kiwivm.security.MultiDexApplication", info.applicationClass)
    }

    @Test
    fun relativeApplicationNames() {
        assertEquals(
            "com.example.app.MyApp",
            AxmlParser.parse(buildAxml("com.example.app", ".MyApp")).applicationClass,
        )
        assertEquals(
            "com.example.app.MyApp",
            AxmlParser.parse(buildAxml("com.example.app", "MyApp")).applicationClass,
        )
        assertEquals(
            "com.example.app.MyApp",
            AxmlParser.parse(buildAxml("com.example.app", ".MyApp", utf8Pool = false))
                .applicationClass,
        )
    }

    @Test
    fun missingApplicationName() {
        val info = AxmlParser.parse(buildAxml("com.example.app", null))
        assertEquals("com.example.app", info.packageName)
        assertNull(info.applicationClass)
    }

    @Test
    fun typedValueOnly() {
        val info = AxmlParser.parse(
            buildAxml("com.example.app", "Epic.ProtectApp", rawValueMissing = true),
        )
        assertEquals("com.example.app", info.packageName)
        assertEquals("Epic.ProtectApp", info.applicationClass)
    }

    @Test
    fun longStringInUtf8Pool() {
        val longApp = "com.example." + "a".repeat(200) + ".MyApp"
        val info = AxmlParser.parse(buildAxml("com.example.app", longApp))
        assertEquals(longApp, info.applicationClass)
    }

    @Test
    fun garbageAndTruncated() {
        assertEquals(AxmlParser.ManifestInfo(), AxmlParser.parse(ByteArray(0)))
        assertEquals(AxmlParser.ManifestInfo(), AxmlParser.parse(ByteArray(100) { 0xFF.toByte() }))
        val axml = buildAxml("com.example.app", ".MyApp")
        // 截断不抛错（结果可能为空或部分）
        AxmlParser.parse(axml.copyOf(axml.size / 2))
        AxmlParser.parse(axml.copyOf(8))
    }
}

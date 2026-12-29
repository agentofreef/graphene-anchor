package local.grapheneanchor.phone

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.DataInputStream
import java.io.File
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.StandardOpenOption.CREATE_NEW
import java.nio.file.StandardOpenOption.SYNC
import java.nio.file.StandardOpenOption.WRITE
import java.security.KeyStore
import java.text.Normalizer
import java.util.HexFormat
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

private const val MAX_FILE = 1024 * 1024
private const val MAX_PREVIEW = 64 * 1024
private const val MAX_MANIFEST = 16 * 1024
private const val IV_BYTES = 12
private const val OVERHEAD = IV_BYTES + 16
private const val KEYSTORE = "AndroidKeyStore"
private val hex = HexFormat.of()

private fun ByteBuffer.field(length: Int) = ByteArray(length).also { get(it) }

private fun validComponent(name: String): Boolean = name.isNotBlank() && name != "." && name != ".." &&
    name.toByteArray().size <= 255 && name.none {
        it in "/\\:" || it.isISOControl() || it.category == CharCategory.FORMAT || it == '\u2028' || it == '\u2029'
    }

private data class VaultEntry(val id: String, val size: Int, val digest: ByteArray, val label: String) {
    val alias get() = "ga03.object.$id"
}

private fun parseVault(permission: Permission, manifest: ByteArray): List<VaultEntry> {
    require(manifest.size <= MAX_MANIFEST)
    val input = ByteBuffer.wrap(manifest)
    require(input.field(4).contentEquals("GAV1".toByteArray()))
    val operation = when (permission) {
        Permission.PROTECT -> 1
        Permission.PREVIEW -> 2
        Permission.EXPORT -> 3
        else -> error("Not a vault permission")
    }
    require(input.get().toInt() == operation && input.field(32).any { it != 0.toByte() })
    val count = input.get().toInt()
    require(count in 1..4 && (count == 1 || permission == Permission.EXPORT))
    val ids = mutableSetOf<String>()
    val targets = mutableSetOf<String>()
    return List(count) {
        val id = input.field(16)
        require(id.any { it != 0.toByte() } && ids.add(hex.formatHex(id)) && input.int == 1)
        val size = input.int
        require(size in 1..MAX_FILE)
        val digest = input.field(32)
        val length = input.short.toInt()
        require(length in 0..1023)
        val label = input.field(length).decodeToString(throwOnInvalidSequence = true)
        when (permission) {
            Permission.PROTECT -> require(validComponent(label))
            Permission.PREVIEW -> require(label.isEmpty() && size <= MAX_PREVIEW)
            Permission.EXPORT -> {
                require(label.startsWith('/') && label.drop(1).split('/').all(::validComponent))
                require(targets.add(Normalizer.normalize(label, Normalizer.Form.NFC).lowercase()))
            }
            else -> error("Not a vault permission")
        }
        VaultEntry(hex.formatHex(id), size, digest, label)
    }.also { require(!input.hasRemaining()) }
}

private fun requestTag(workspace: ByteArray, index: Int) =
    ("GAV1/request".toByteArray() + workspace + index.toByte()).sha256()

private fun replyTag(workspace: ByteArray, index: Int, body: ByteArray) =
    ("GAV1/reply".toByteArray() + workspace + index.toByte() + body.sha256()).sha256()

private fun checkText(bytes: ByteArray) {
    val text = Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes))
    try {
        require(text.none { it.isISOControl() && it !in "\t\r\n" })
    } finally {
        text.clear()
        while (text.hasRemaining()) text.put('\u0000')
    }
}

internal fun seal(key: SecretKey, binding: ByteArray, bytes: ByteArray): ByteArray {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    cipher.updateAAD(binding)
    val iv = cipher.iv
    check(iv.size == IV_BYTES)
    return (iv + cipher.doFinal(bytes)).also { check(it.size == bytes.size + OVERHEAD) }
}

internal fun unseal(key: SecretKey, binding: ByteArray, bytes: ByteArray): ByteArray {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, bytes, 0, IV_BYTES))
    cipher.updateAAD(binding)
    return cipher.doFinal(bytes, IV_BYTES, bytes.size - IV_BYTES)
}

private class VaultObject(directory: File, val entry: VaultEntry, private val keys: KeyStore) {
    private val path = File(directory, entry.alias).toPath()
    private val catalogBinding = "GAV1/catalog/${entry.id}".toByteArray()
    private val key get() = keys.getKey(entry.alias, null) as SecretKey

    fun requireNew() {
        check(Files.notExists(path, NOFOLLOW_LINKS) && !keys.containsAlias(entry.alias))
    }

    fun load(): ByteArray {
        check(Files.isRegularFile(path, NOFOLLOW_LINKS))
        val bytes = Files.newInputStream(path, NOFOLLOW_LINKS).use { input ->
            input.readNBytes(MAX_MANIFEST + 32 + OVERHEAD + 1).also {
                require(it.size in (32 + OVERHEAD + 1)..(MAX_MANIFEST + 32 + OVERHEAD))
            }
        }
        val record = unseal(key, catalogBinding, bytes)
        val original = record.copyOf(record.size - 32)
        val trusted = parseVault(Permission.PROTECT, original).single()
        require(trusted.id == entry.id && trusted.size == entry.size)
        require(entry.digest.contentEquals(record.copyOfRange(original.size, record.size)))
        return original
    }

    fun protect(original: ByteArray, body: ByteArray, checkActive: () -> Unit, deliver: (ByteArray) -> Unit) {
        val spec = KeyGenParameterSpec.Builder(entry.alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUnlockedDeviceRequired(true)
            .build()
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        generator.init(spec)
        val created = synchronized(VaultObject::class.java) {
            requireNew()
            checkActive()
            generator.generateKey()
        }
        var written = false
        try {
            checkActive()
            val sealed = seal(created, "GAV1/body".toByteArray() + original, body)
            val record = seal(created, catalogBinding, original + sealed.sha256())
            checkActive()
            Files.newOutputStream(path, CREATE_NEW, WRITE, SYNC).use {
                written = true
                it.write(record)
            }
            deliver(sealed)
        } catch (failure: Exception) {
            try {
                keys.deleteEntry(entry.alias)
            } finally {
                if (written) Files.deleteIfExists(path)
            }
            throw failure
        }
    }

    fun decrypt(original: ByteArray, body: ByteArray, checkRelease: () -> Unit): ByteArray {
        check(load().contentEquals(original))
        checkRelease()
        return unseal(key, "GAV1/body".toByteArray() + original, body)
    }
}

internal class VaultRequest(directory: File, private val permission: Permission, manifest: ByteArray) {
    private val used = AtomicBoolean()
    private val approved = manifest.copyOf()
    private val workspace = approved.sha256()
    private val objects: List<VaultObject>
    private val originals: List<ByteArray>
    val description: String

    init {
        val entries = parseVault(permission, approved)
        require(Files.isDirectory(directory.toPath(), NOFOLLOW_LINKS))
        val keys = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        objects = entries.map { VaultObject(directory, it, keys) }
        originals = objects.map {
            if (permission == Permission.PROTECT) {
                it.requireNew()
                approved
            } else it.load()
        }
        description = buildString {
            append(when (permission) {
                Permission.PROTECT -> "导入保护库 · 保留原件"
                Permission.PREVIEW -> "仅预览 UTF-8 文本 · 不授权导出"
                Permission.EXPORT -> "一次性明文导出 · 已交付的副本不可撤回"
                else -> error("Not a vault permission")
            })
            append(" · 共 ${objects.size} 个文件")
            originals.forEachIndexed { index, original ->
                val trusted = parseVault(Permission.PROTECT, original).single()
                append("\n${index + 1}. \u2068${trusted.label}\u2069 · 版本 1 · ${trusted.size} 字节")
                append("\nID ${trusted.id}")
                if (permission == Permission.EXPORT) append("\n目标：\u2068${entries[index].label}\u2069")
            }
        }
    }

    fun serve(input: DataInputStream, output: OutputStream, checkActive: () -> Unit, checkRelease: () -> Unit) {
        check(used.compareAndSet(false, true))
        objects.forEachIndexed { index, item ->
            checkActive()
            val tag = requestTag(workspace, index)
            require(tag.contentEquals(ByteArray(tag.size).also(input::readFully)))
            val protecting = permission == Permission.PROTECT
            val body = ByteArray(item.entry.size + if (protecting) 0 else OVERHEAD)
            try {
                input.readFully(body)
                require(input.available() == 0 && body.sha256().contentEquals(item.entry.digest))
                checkRelease()
                fun deliver(result: ByteArray) {
                    val header = replyTag(workspace, index, result)
                    checkRelease()
                    output.write(header)
                    for (offset in result.indices step 65536) {
                        checkActive()
                        output.write(result, offset, minOf(65536, result.size - offset))
                    }
                    output.flush()
                }
                if (protecting) {
                    item.protect(approved, body, checkActive, ::deliver)
                } else {
                    val original = originals[index]
                    val plain = item.decrypt(original, body, checkRelease)
                    try {
                        require(plain.size == item.entry.size)
                        require(plain.sha256().contentEquals(parseVault(Permission.PROTECT, original).single().digest))
                        if (permission == Permission.PREVIEW) checkText(plain)
                        deliver(plain)
                    } finally {
                        plain.fill(0)
                    }
                }
            } finally {
                body.fill(0)
            }
        }
    }

    companion object {
        fun selfCheck() {
            val body = "abc".toByteArray()
            val manifest = hex.parseHex("4741563101" + "01".repeat(32) + "01" + "02".repeat(16) +
                "0000000100000003" + hex.formatHex(body.sha256()) + "0005612e747874")
            val scope = manifest.sha256()
            check(parseVault(Permission.PROTECT, manifest).single().label == "a.txt")
            check(hex.formatHex(scope) == "8e27942ddc45b7653817bca4d0929578ac77fb344a89dc224d71e838f42847a5")
            check(hex.formatHex(requestTag(scope, 0)) == "2407eb7dfd03a21673c003c3d7d0ddcc6722d3fceeb5c1576224e2b8c2dd0338")
            check(hex.formatHex(replyTag(scope, 0, body)) == "f5701ee77d629fed55a6db3f3a3b84f314fdced5e3a2da1ac30bbf40cc00d2ea")
            check(runCatching { parseVault(Permission.EXPORT, manifest) }.isFailure)
            for (position in listOf(4, 37, 57, manifest.lastIndex)) {
                val bad = manifest.copyOf().apply { this[position] = '/'.code.toByte() }
                check(runCatching { parseVault(Permission.PROTECT, bad) }.isFailure)
            }
            check(runCatching { parseVault(Permission.PROTECT, manifest + 0.toByte()) }.isFailure)
            check(runCatching { checkText(byteArrayOf(0)) }.isFailure)
            checkText(body)
        }
    }
}

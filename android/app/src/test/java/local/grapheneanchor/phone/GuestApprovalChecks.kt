package local.grapheneanchor.phone

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

// Synthetic controls only. Also run by android/check-pages without a device.
internal object GuestApprovalChecks {
    private val volume = ByteArray(32) { 1 }
    private val headerHash = ByteArray(32) { 2 }
    private val nonce = ByteArray(32) { 3 }
    private const val instance = "AABBCCDD-2206-4DB7-8647-648E79A33440"
    private const val usb = "USB 键盘 · VID 046D PID C52B · 实例 $instance"
    private class Item(val source: String, val destination: String, val size: Long = 0,
                       val digest: ByteArray = ByteArray(0).sha256())
    private val file = Item("/Mac/合同.txt", "/Guest/合同.txt", 42, ByteArray(42) { 7 }.sha256())
    private val device = Item(usb, "虚拟机")
    private val folder = Item("/Users/test/项目 A", "/My Shared Files/项目 A", digest = ByteArray(32) { it.toByte() })

    private fun manifest(
        op: Int = 13, items: List<Item> = listOf(when (op) {
            15 -> device
            16 -> folder
            else -> file
        }),
        id: ByteArray = volume, hash: ByteArray = headerHash, random: ByteArray = nonce
    ): ByteArray {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { out ->
            out.writeBytes("GAX1")
            out.writeByte(op)
            out.write(id)
            out.write(hash)
            out.write(random)
            out.writeShort(items.size)
            for (item in items) {
                out.writeLong(item.size)
                if (op != 15) out.write(item.digest)
                for (value in listOf(item.source, item.destination)) {
                    val text = value.toByteArray()
                    out.writeShort(text.size)
                    out.write(text)
                }
            }
        }
        return bytes.toByteArray()
    }

    private fun rejected(block: () -> Unit) {
        check(runCatching(block).exceptionOrNull() is Exception) { "Expected rejection" }
    }

    fun manifests() {
        fun parse(bytes: ByteArray) = GuestManifest.parse(Permission.IMPORT_TO_GUEST, bytes)
        val original = manifest()
        val parsed = parse(original)
        check(parsed.items.single().let { it.size == 42L && it.source == file.source && it.destination == file.destination })
        check(parsed.totalSize == 42L)
        for (length in original.indices) rejected { parse(original.copyOf(length)) }
        rejected { parse(original + 0.toByte()) }
        rejected { parse(original.copyOf().also { it[3] = '2'.code.toByte() }) }
        rejected { parse(manifest(14)) }
        rejected { GuestManifest.parse(Permission.PROTECT, manifest(5)) }
        rejected { parse(manifest(id = ByteArray(32))) }
        rejected { parse(manifest(hash = ByteArray(32))) }
        rejected { parse(manifest(random = ByteArray(32))) }
        rejected { parse(manifest(items = emptyList())) }
        val many = List(65) { Item("/M/$it", "/G/$it") }
        check(parse(manifest(items = many.take(64))).items.size == 64)
        rejected { parse(manifest(items = many)) }
        // Source follows the fixed header, size, content SHA-256 and u16 length.
        val lengthOffset = 103 + 8 + 32
        rejected { parse(original.copyOf().also { it[lengthOffset + 3] = 0xff.toByte() }) }
        rejected { parse(original.copyOf().also { it[lengthOffset] = 0x7f }) }
        fun files(vararg entries: Item) = parse(manifest(items = entries.toList()))
        val maximum = Item("/m/f", "/g/f", Long.MAX_VALUE)
        check(files(maximum, Item("/m/g", "/g/g")).totalSize == Long.MAX_VALUE)
        rejected { files(maximum, file) }
        rejected { files(Item("/a", "/a", -1)) }
        rejected { files(Item("/a", "/b")) }
        for (path in listOf("", "a", "/", "/a/", "//a", "/./a", "/../a", "/x//a", "/x\\a/a", "/x:a/a",
            "/\u0000/a", "/\u0085/a", "/\r/a", "/\n/a", "/\u2028/a", "/\u2029/a", "/\u202e/a", "/\udb40\udc01/a")) {
            rejected { files(Item(path, "/a")) }
            rejected { files(Item("/a", path)) }
        }
        val long = "/" + "文".repeat(340) + "/a"
        files(Item(long, long))
        rejected { files(Item("/z$long", "/a")) }
        rejected { files(Item("/a", "/z$long")) }
        rejected { files(file, file) }
        rejected { files(Item("/a", "/D/a"), Item("/A", "/d/A")) }
        rejected { files(Item("/a", "/é/a"), Item("/a", "/e\u0301/a")) }
        val large = List(8) { Item("/" + "x".repeat(1020) + "/$it", "/" + "y".repeat(958) + "/$it") }
        val extra = 16_384 - manifest(items = large).size
        fun padded(n: Int) = manifest(items = large.mapIndexed { index, item ->
            val padding = n / large.size + if (index < n % large.size) 1 else 0
            Item(item.source, "/" + "z".repeat(padding) + item.destination.drop(1))
        })
        check(parse(padded(extra)).items.size == 8)
        rejected { parse(padded(extra + 1)) }
        fun peripheral(vararg items: Item) = GuestManifest.parse(Permission.ATTACH_USB, manifest(15, items.toList()))
        check(peripheral(device).items.single().source == usb)
        rejected { peripheral(device, device) }
        rejected { peripheral(Item(usb, "虚拟机", 1)) }
        rejected { peripheral(Item(usb, "Mac")) }
        for (bad in listOf("", " ", "USB", "USB 鼠标 · VID 046D PID C52B", "/dev/disk1",
            usb.replace("键盘", ""), usb.replace("键盘", "键/盘"), usb.replace("键盘", "键\\盘"),
            usb.replace("键盘", "键\n盘"), usb.replace("键盘", "键\u2067盘"), usb.replace("046D", "nope"),
            usb.replace("046D", "0000"), usb.replace("C52B", "FFFF"), usb.replace("C52B", ""),
            usb.replace(instance, "1-2-3-4-5"), usb.replace(instance, "00000000-0000-0000-0000-000000000000"))) {
            rejected { peripheral(Item(bad, "虚拟机")) }
        }
    }

    fun contentDigests() {
        GuestManifest.selfCheck()
        for (permission in listOf(Permission.IMPORT_TO_GUEST, Permission.EXPORT_FROM_GUEST)) {
            val op = permission.prefix.last().toInt()
            val empty = Item("/a", "/b/a")
            fun parse(vararg items: Item) = GuestManifest.parse(permission, manifest(op, items.toList()))
            val batch = parse(file, empty)
            check(batch.items[0].digest.contentEquals(file.digest))
            check(batch.items[1].digest.contentEquals(empty.digest))
            for (bad in listOf(byteArrayOf(), ByteArray(31) { 1 }, ByteArray(32), ByteArray(33) { 1 })) {
                val missing = Item("/z", "/b/z", 0, bad)
                rejected { parse(missing) }
                rejected { parse(file, missing) }
            }
        }
        val usb = manifest(15)
        check(GuestManifest.parse(Permission.ATTACH_USB, usb).items.single().digest == null)
        val extra = usb.copyOf(111) + file.digest + usb.copyOfRange(111, usb.size)
        rejected { GuestManifest.parse(Permission.ATTACH_USB, extra) }
    }

    fun folderShares() {
        fun parse(bytes: ByteArray) = GuestManifest.parse(Permission.SHARE_FOLDER, bytes)
        fun share(source: String = folder.source, target: String = "/My Shared Files/${source.substringAfterLast('/')}",
                  size: Long = 0, identity: ByteArray = folder.digest) =
            parse(manifest(16, listOf(Item(source, target, size, identity))))

        val body = manifest(16)
        val parsed = parse(body)
        val item = parsed.items.single()
        check(parsed.totalSize == 0L && item.size == 0L && item.digest.contentEquals(folder.digest))
        check(item.source == folder.source && item.destination == folder.destination)
        check(share("/.hidden").items.single().destination == "/My Shared Files/.hidden")
        for (length in body.indices) rejected { parse(body.copyOf(length)) }
        rejected { parse(body + 0.toByte()) }
        rejected { parse(manifest(16, emptyList())) }
        rejected { parse(manifest(16, listOf(folder, Item("/B", "/My Shared Files/B", digest = folder.digest)))) }
        rejected { parse(manifest(13, listOf(folder))) }
        rejected { GuestManifest.parse(Permission.IMPORT_TO_GUEST, body) }
        for (size in listOf(-1L, 1L, Long.MAX_VALUE)) rejected { share(size = size) }
        for (bad in listOf(byteArrayOf(), ByteArray(31) { 1 }, ByteArray(32), ByteArray(33) { 1 })) {
            rejected { share(identity = bad) }
        }
        for (source in listOf("", "/", "a", "//a", "/a/", "/a//b", "/.", "/..", "/a/.", "/a/..", "/./a",
            "/../a", "/a:b/c", "/a\\b/c", "/a\nb/c", "/a\u202eb/c", "/工作区文件传输.app", "/a/工作区文件传输.ApP")) {
            rejected { share(source) }
        }
        for (target in listOf("/项目 A", "/my shared files/项目 A", "/My Shared Files/项目 a",
            "/My Shared Files/other/项目 A", "/My Shared Files//项目 A", "/My Shared Files/项目 A/")) {
            rejected { share(target = target) }
        }
        rejected { share("/é", "/My Shared Files/e\u0301") }
    }

    class Mac {
        private val client = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val key = PhoneIdentity.point(client.public as ECPublicKey)
        val proof = ByteArray(65) { 4 }
        val binding = ByteArray(32) { 5 }
        fun header(op: Int, scope: ByteArray, session: Int = 6, phone: ByteArray = proof) =
            "GA03".toByteArray() + op.toByte() + phone.sha256() + scope +
                ByteArray(32) { session.toByte() } + binding + key.sha256()

        fun sign(value: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
            initSign(client.private)
            update(value)
            val der = sign()
            byteArrayOf(der.size.toByte()) + der
        }

        fun frame(header: ByteArray, body: ByteArray = byteArrayOf()) =
            header + key + sign(header) + ByteBuffer.allocate(2).putShort(body.size.toShort()).array() + body
    }

    fun parallelDisks() {
        val directory = Files.createTempDirectory("ga-dual-").toFile()
        try {
            val registry = ClientRegistry(directory)
            val mac = Mac()
            registry.enroll(mac.key) {}
            fun control(op: Int, id: ByteArray, session: Int, body: ByteArray = byteArrayOf()): PhoneProtocol {
                val frame = mac.frame(mac.header(op, id, session), body)
                return PhoneProtocol(DataInputStream(frame.inputStream()), mac.proof, mac.binding, registry)
            }
            val presence = control(8, volume, 1)
            val a = control(12, volume, 2)
            val second = volume.copyOf().apply { this[lastIndex] = 9 }
            val b = control(12, second, 3)
            val third = control(12, nonce, 4)
            a.checkDiskAdmission(emptyList())
            b.checkDiskAdmission(listOf(a))
            check(a.workspace == b.workspace && !a.headerHash.contentEquals(b.headerHash))
            for (op in listOf(3, 10, 12)) {
                // Even a fresh header or different format cannot open the same full volume ID.
                rejected { control(op, volume, 5).checkDiskAdmission(listOf(a)) }
                control(op, second, 6).checkDiskAdmission(listOf(a))
                rejected { control(op, nonce, 7).checkDiskAdmission(listOf(a, b)) }
            }
            for (op in listOf(2, 9, 11)) {
                val create = control(op, nonce, 8)
                create.checkDiskAdmission(emptyList())
                rejected { create.checkDiskAdmission(listOf(a)) }
                rejected { a.checkDiskAdmission(listOf(create)) }
            }

            val link = BleConnection()
            var liveA = true
            val firstDisk = GuestVolume(a, presence, link) { liveA }
            var liveB = true
            val secondDisk = GuestVolume(b, presence, link) { liveB }
            fun keepVault(vararg disks: GuestVolume, foreground: Boolean = true,
                          failure: Throwable? = java.io.EOFException()) =
                firstDisk.keepsVaultOnClose(disks.asList(), foreground, failure)
            check(keepVault(firstDisk, secondDisk))
            check(!keepVault(firstDisk))
            check(!keepVault(secondDisk, foreground = false))
            check(!keepVault(secondDisk, failure = java.net.SocketTimeoutException()))
            check(!keepVault(secondDisk, failure = IllegalStateException("invalid proof")))
            check(!keepVault(GuestVolume(a, presence, link) { true }))
            check(!keepVault(GuestVolume(b, control(8, volume, 12), link) { true }))
            check(!keepVault(GuestVolume(b, presence, BleConnection()) { true }))
            liveB = false
            check(!keepVault(secondDisk))
            liveB = true
            fun request(opening: PhoneProtocol, id: ByteArray = opening.workspaceId): PhoneProtocol {
                val body = manifest(id = id, hash = opening.headerHash)
                return control(13, body.sha256(), 9, body)
            }
            rejected { secondDisk.bind(request(a), presence, link) }
            rejected { firstDisk.bind(request(b), presence, link) }
            rejected { firstDisk.bind(request(a, second), presence, link) }
            firstDisk.bind(request(a), presence, link)
            liveA = false
            check(keepVault(secondDisk))
            check(!secondDisk.keepsVaultOnClose(listOf(firstDisk), true, java.io.EOFException()))
            rejected { firstDisk.checkLive() }
            secondDisk.bind(request(b), presence, link)
            third.checkDiskAdmission(listOf(b))
            rejected { secondDisk.bind(request(b), presence, link) }
            link.invalidate()
            check(!keepVault(secondDisk))
            rejected { secondDisk.checkLive() }
        } finally {
            directory.deleteRecursively()
        }
    }

    fun controls() {
        val directory = Files.createTempDirectory("ga-guest-").toFile()
        try {
            val registry = ClientRegistry(directory)
            val mac = Mac()
            val stranger = Mac()
            val link = BleConnection()
            var data = byteArrayOf().inputStream()
            val input = DataInputStream(object : InputStream() {
                override fun read() = data.read()
                override fun available() = data.available()
            })
            fun parse(frame: ByteArray, proof: ByteArray = mac.proof, tls: ByteArray = mac.binding): PhoneProtocol {
                data = frame.inputStream()
                return PhoneProtocol(input, proof, tls, registry)
            }
            fun control(op: Int, session: Int = 6) = parse(mac.frame(mac.header(op, volume, session)))
            val original = manifest()
            rejected { parse(mac.frame(mac.header(13, original.sha256()), original)) }
            registry.enroll(mac.key) {}
            fun issue(session: PhoneProtocol, header: ByteArray, n: Long, prefix: ByteArray = byteArrayOf()): Challenge {
                data = (prefix + header + ByteBuffer.allocate(8).putLong(n).array() +
                    ByteArray(32) { n.toByte() }).inputStream()
                return session.readChallenge(input.readByte(), 1_000 + n * 2_000)
            }
            fun receipt(header: ByteArray): ByteArray {
                val body = "RDY1".toByteArray() + header.sha256()
                return body + mac.sign(body)
            }
            for (op in listOf(2, 3, 8, 9, 10, 11, 12)) {
                val header = mac.header(op, volume)
                val signed = receipt(header)
                rejected { issue(control(op), header, 1, signed) }
                for (bad in listOf(signed.copyOf(36), signed.copyOf().apply { this[lastIndex] = (last().toInt() xor 1).toByte() },
                    signed.copyOf(36) + stranger.sign(signed.copyOf(36)), receipt(mac.header(op, volume, 7)),
                    signed + signed)) {
                    val test = control(op)
                    issue(test, header, 1)
                    rejected { issue(test, header, 2, bad) }
                    check(!test.readyForBackground)
                }
                val session = control(op)
                val first = issue(session, header, 1)
                session.didSendNormalProof(first)
                check(!session.readyForBackground)
                val second = issue(session, header, 2, signed)
                session.didSendNormalProof(first)
                check(!session.readyForBackground)
                session.didSendNormalProof(second)
                check(session.readyForBackground)
                rejected { issue(session, header, 3, signed) }
                session.didSendNormalProof(issue(session, header, 3))
                check(session.readyForBackground)
            }
            for (op in listOf(1, 5, 6, 7)) {
                val body = if (op == 1) byteArrayOf() else byteArrayOf(1)
                val header = mac.header(op, body.sha256())
                val test = parse(mac.frame(header, body))
                issue(test, header, 1)
                rejected { issue(test, header, 2, receipt(header)) }
            }
            val presence = control(8)
            val second = control(8, 7)
            val disk = control(12)
            var ready = true
            val scope = GuestVolume(disk, presence, link) { ready }
            for ((op, permission) in mapOf(13 to Permission.IMPORT_TO_GUEST, 14 to Permission.EXPORT_FROM_GUEST,
                15 to Permission.ATTACH_USB, 16 to Permission.SHARE_FOLDER)) {
                val random = ByteArray(32) { op.toByte() }
                val body = manifest(op, hash = disk.headerHash, random = random)
                val header = mac.header(op, body.sha256())
                val frame = mac.frame(header, body)
                rejected { parse(mac.frame(header)) }
                rejected { parse(mac.frame(mac.header(op, volume), body)) }
                val wrongOp = if (op == 16) 13 else 16
                rejected { parse(mac.frame(mac.header(wrongOp, body.sha256()), body)) }
                rejected { parse(frame + 1.toByte()) }
                rejected { parse(frame.copyOf().apply { this[4] = 5 }) }
                rejected { parse(frame.copyOf().apply { this[lastIndex] = 0 }) }
                if (op != 15) {
                    val changed = body.copyOf().apply { this[111] = (this[111].toInt() xor 1).toByte() }
                    check(GuestManifest.parse(permission, changed).items.single().digest.contentEquals(changed.copyOfRange(111, 143)))
                    rejected { parse(mac.frame(header, changed)) }
                    val zero = body.copyOf().apply { fill(0, 111, 143) }
                    rejected { parse(mac.frame(mac.header(op, zero.sha256()), zero)) }
                }
                rejected { parse(frame, proof = ByteArray(65) { 9 }) }
                rejected { parse(frame, tls = ByteArray(32) { 8 }) }
                rejected { parse(stranger.frame(stranger.header(op, body.sha256()), body)) }
                rejected { parse(mac.frame(mac.header(8, body.sha256()), body)) }
                rejected { parse(mac.frame(header, body.copyOf(16_385))) }
                val malformed = body + 0.toByte()
                rejected { parse(mac.frame(mac.header(op, malformed.sha256()), malformed)) }
                val transfer = parse(frame)
                check(transfer.permission == permission && transfer.workspaceId.contentEquals(body.sha256()))
                check(permission.isGuestOperation && permission.locksOnDenial && permission.hasManifest &&
                    !permission.needsData && !permission.isFile &&
                    !permission.permitsContinuation && permission.volumeFormat == null)
                val binding = ByteArray(32) { 20 }
                val gad = binding + mac.sign("GAD3".toByteArray() + transfer.headerHash + binding)
                rejected { transfer.verifyDataLink(DataInputStream(gad.inputStream()), binding, registry) }
                fun round(n: Long, challenge: ByteArray, h: ByteArray = header): Challenge {
                    data = (h + ByteBuffer.allocate(8).putLong(n).array() + challenge).inputStream()
                    return transfer.readChallenge(input.readByte(), 1_000 + n * 2_000)
                }
                check(round(1, nonce).round == 1L)
                rejected { issue(transfer, header, 2, receipt(header)) }
                rejected { round(1, volume) }
                rejected { round(2, nonce) }
                rejected { round(2, volume, mac.header(12, volume)) }
                check(round(2, volume).round == 2L)
                rejected { scope.bind(transfer, second, link) }
                rejected { scope.bind(transfer, presence, BleConnection()) }
                rejected { scope.bind(transfer, presence, null) }
                ready = false
                rejected { scope.bind(transfer, presence, link) }
                ready = true
                scope.bind(transfer, presence, link)
                scope.checkLive()
                rejected { scope.bind(parse(frame), presence, link) }
                rejected { scope.bind(parse(mac.frame(mac.header(op, body.sha256(), 9), body)), presence, link) }
            }
            fun request(op: Int = 13, id: ByteArray = volume, hash: ByteArray = disk.headerHash): PhoneProtocol {
                val body = manifest(op, id = id, hash = hash)
                return parse(mac.frame(mac.header(op, body.sha256()), body))
            }
            for (op in listOf(13, 16)) {
                rejected { scope.bind(request(op, id = nonce), presence, link) }
                rejected { scope.bind(request(op, hash = control(12, 7).headerHash), presence, link) }
            }
            rejected { GuestVolume(control(11), presence, link) { true } }
            // Valid signatures under different trust relationships must not be
            // spliced together, even with a copied disk ID and header hash.
            val sameDisk = manifest(hash = disk.headerHash)
            val otherPhone = ByteArray(65) { 22 }
            val onOtherPhone = parse(mac.frame(mac.header(13, sameDisk.sha256(), phone = otherPhone), sameDisk), otherPhone)
            rejected { scope.bind(onOtherPhone, presence, link) }
            val otherRegistry = ClientRegistry(Files.createDirectory(directory.toPath().resolve("other")).toFile())
            otherRegistry.enroll(stranger.key) {}
            val otherFrame = stranger.frame(stranger.header(13, sameDisk.sha256()), sameDisk)
            val onOtherMac = PhoneProtocol(DataInputStream(otherFrame.inputStream()), mac.proof, mac.binding, otherRegistry)
            rejected { scope.bind(onOtherMac, presence, link) }
            // A fresh file request can coexist with the share. Nonces are shared across operations.
            scope.bind(request(), presence, link)
            for (op in listOf(14, 16)) rejected { scope.bind(request(op), presence, link) }
            for (op in listOf(3, 10, 12)) {
                val open = control(op)
                GuestVolume(open, presence, link) { true }.bind(request(hash = open.headerHash), presence, link)
            }
            ready = false
            rejected { scope.checkLive() }
            ready = true
            link.invalidate()
            rejected { scope.checkLive() }
            val fresh = manifest(hash = disk.headerHash, random = headerHash)
            rejected { scope.bind(parse(mac.frame(mac.header(13, fresh.sha256()), fresh)), presence, link) }
        } finally {
            directory.deleteRecursively()
        }
    }

    fun backupPermissions() {
        for ((code, name) in mapOf(17 to "EXPORT_VOLUME", 18 to "RESTORE_VOLUME")) {
            val permission = Permission.entries.singleOrNull { it.prefix.last().toInt() == code }
            check(permission?.name == name) { "Missing GA03 operation $code" }
            checkNotNull(permission)
            check(permission.hasManifest && permission.locksOnDenial && !permission.needsData &&
                !permission.isGuestOperation && !permission.isFile && permission.volumeFormat == null &&
                !permission.permitsContinuation)
        }
    }

    fun controlBufferWipe() {
        class Probe(source: InputStream) : ControlBuffer(source) {
            val storage get() = buf
        }
        val config = ByteArray(4096) { 7 }
        var data = config.inputStream()
        val buffer = Probe(object : InputStream() {
            override fun read() = data.read()
            override fun read(bytes: ByteArray, off: Int, len: Int) = data.read(bytes, off, len)
        })
        val input = DataInputStream(buffer)
        val parsed = ByteArray(config.size).also(input::readFully)
        val storage = buffer.storage
        check(storage.any { it != 0.toByte() })
        buffer.clearConsumed()
        check(storage.all { it == 0.toByte() } && parsed.contentEquals(config))
        // The next proof still has its original framing. Never discard unread bytes.
        data = byteArrayOf(1, 2, 3).inputStream()
        check(input.readUnsignedByte() == 1)
        rejected { buffer.clearConsumed() }
        check(input.readUnsignedShort() == 0x0203)
        input.close()
        check(storage.all { it == 0.toByte() })

        // A malformed or truncated request can exit before clearConsumed.
        val interrupted = Probe(config.inputStream())
        val partial = interrupted.storage
        check(interrupted.read() == 7)
        interrupted.close()
        check(partial.all { it == 0.toByte() })
    }

    fun backupInterruptions() {
        for (permission in listOf(Permission.EXPORT_VOLUME, Permission.RESTORE_VOLUME)) {
            fun committed() = checkNotNull(TransferApproval.begin(permission, 0)).apply { commit(100) }
            fun locks(approval: TransferApproval, failure: Exception) = approval.locksOnEnd(
                byUser = false, timedOut = authorizationTimedOut(101, 1_100, Long.MAX_VALUE, false, failure)
            )
            check(locks(committed(), java.io.IOException("Receipt write failed"))) {
                "Receipt failure must lock the workspace"
            }
            val waiting = committed()
            check(locks(waiting, java.io.EOFException())) { "EOF before first proof must lock the workspace" }
            check(locks(waiting, java.io.IOException("Proof write failed")))
            waiting.firstProofDelivered()
            check(!locks(waiting, java.io.EOFException())) // Clean close after a successful proof.
            check(waiting.locksOnEnd(byUser = true, timedOut = false))
            check(waiting.locksOnEnd(byUser = false, timedOut = true))
            rejected { waiting.firstProofDelivered() }
            rejected { checkNotNull(TransferApproval.begin(permission, 0)).firstProofDelivered() }
        }
    }

    fun decisions() {
        val transfers = setOf(Permission.PROTECT, Permission.EXPORT, Permission.IMPORT_TO_GUEST,
            Permission.EXPORT_FROM_GUEST, Permission.ATTACH_USB, Permission.SHARE_FOLDER)
        val backups = setOf(Permission.EXPORT_VOLUME, Permission.RESTORE_VOLUME)
        check(Permission.entries.filter { TransferApproval.begin(it, 0) != null }.toSet() == transfers + backups)
        for (permission in transfers + backups) {
            fun pending() = checkNotNull(TransferApproval.begin(permission, 123))
            val timeout = pending()
            check(timeout.until == 60_123L)
            rejected { timeout.commit(timeout.until) }
            check(timeout.locksOnEnd(byUser = false, timedOut = true))
            check(pending().locksOnEnd(byUser = true, timedOut = false))
            check(pending().locksOnEnd(byUser = false, timedOut = false)) // Mac approval timer expired first.
            val running = pending()
            running.commit(running.until - 1)
            if (permission.isBackup) {
                check(running.locksOnEnd(byUser = false, timedOut = false))
                running.firstProofDelivered()
            }
            check(!running.locksOnEnd(byUser = false, timedOut = false)) // Completed control socket closed.
            check(running.locksOnEnd(byUser = true, timedOut = false)) // Explicit revocation.
            rejected { running.commit(running.until - 1) }
        }
    }

    fun activeTimeouts() {
        for (permission in Permission.entries.filter { it.locksOnDenial }) {
            val approval = checkNotNull(TransferApproval.begin(permission, 0))
            approval.commit(100)
            if (permission.isBackup) approval.firstProofDelivered()
            fun locks(now: Long, deadline: Long, dataDeadline: Long = Long.MAX_VALUE,
                      alarm: Boolean = false, failure: Exception? = null): Boolean =
                approval.locksOnEnd(false, authorizationTimedOut(now, deadline, dataDeadline, alarm, failure))
            check(!locks(1_099, 1_100))
            check(locks(1_099, 1_100, alarm = true))
            check(locks(1_100, 1_100))
            check(locks(1_101, 1_100, failure = java.io.EOFException()))
            check(locks(2_500, 3_100, failure = java.util.concurrent.TimeoutException()))
            // A subsequent proof extends the control deadline beyond the original approval window.
            check(!locks(61_000, 62_000, failure = java.io.EOFException()))
            if (permission.needsData) {
                check(!locks(30_099, 31_100, 30_100))
                check(locks(30_099, 31_100, 30_100, alarm = true))
                check(locks(30_100, 31_100, 30_100))
                check(locks(30_101, 31_100, 30_100, failure = java.io.EOFException()))
                check(locks(30_099, 31_100, 30_100, failure = java.net.SocketTimeoutException()))
            }
        }
    }

    fun run() {
        manifests()
        contentDigests()
        folderShares()
        controls()
        parallelDisks()
        backupPermissions()
        VolumeBackupChecks.run()
        backupInterruptions()
        controlBufferWipe()
        decisions()
        activeTimeouts()
    }
}

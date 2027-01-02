package local.grapheneanchor.phone

import java.nio.ByteBuffer
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal object PairingChecks {
    fun checkPermissions() {
        check(Permission.entries.filter { it.permitsContinuation } ==
            listOf(Permission.CREATE, Permission.OPEN, Permission.PRESENCE, Permission.CREATE_LOCAL, Permission.OPEN_LOCAL,
                Permission.CREATE_SESSION, Permission.OPEN_SESSION))
        check(Permission.entries.map { it.prefix.last().toInt() } == (1..18).toList())
        check(Permission.entries.filter { it.isBackup } == listOf(Permission.EXPORT_VOLUME, Permission.RESTORE_VOLUME))
        check(Permission.entries.filter { it.isBackup }.all {
            it.hasManifest && it.locksOnDenial && !it.isFile && !it.needsData &&
                !it.isGuestOperation && it.volumeFormat == null && !it.permitsContinuation
        })
        check(Permission.entries.filter { it.isGuestOperation } ==
            listOf(Permission.IMPORT_TO_GUEST, Permission.EXPORT_FROM_GUEST, Permission.ATTACH_USB, Permission.SHARE_FOLDER))
        check(Permission.entries.filter { it.isGuestOperation }.all {
            it.hasManifest && it.locksOnDenial && !it.isFile && !it.needsData &&
                it.volumeFormat == null && !it.permitsContinuation
        })
        check(Permission.entries.filter { it.volumeFormat == VolumeFormat.GA02 } == listOf(Permission.CREATE, Permission.OPEN))
        check(Permission.entries.filter { it.volumeFormat == VolumeFormat.GA04 } ==
            listOf(Permission.CREATE_LOCAL, Permission.OPEN_LOCAL))
        check(Permission.entries.filter { it.volumeFormat == VolumeFormat.GA05 } ==
            listOf(Permission.CREATE_SESSION, Permission.OPEN_SESSION))
        check(BackgroundDuration.DEFAULT_SECONDS == 1_200 && BackgroundDuration.MAX_SECONDS == 10_800)
        val now = 300L
        for (seconds in BackgroundDuration.PRESETS_SECONDS) {
            val deadline = now + seconds * 1_000L
            check(ContinuationProof.acceptsWindow(now, deadline, seconds))
            check(!ContinuationProof.acceptsWindow(deadline, deadline, seconds))
            check(!ContinuationProof.acceptsWindow(now, deadline + 1, seconds))
        }
        check(!ContinuationProof.acceptsWindow(now, now + 1, 1_201))
        check(!ContinuationProof.acceptsWindow(now, now + 1, 10_801))
    }

    fun run() {
        checkPermissions()
        check(PhoneIdentity.exporterLabel(false) == "EXPORTER-Channel-Binding")
        check(PhoneIdentity.exporterLabel(true) == "EXPORTER-GrapheneAnchor-BLE-v1")
        val now = System.currentTimeMillis()
        val signingKey = ByteArray(65) { 4 }
        val key = ByteArray(32) { 7 }
        val ticket = ByteBuffer.wrap(ByteArray(32) { 9 }).putLong(now + 60_000).array()
        val pin = ByteArray(97) { it.toByte() }
        fun encoded(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)
        val fields = listOf("GAQR2", "B", "0", "0", encoded(signingKey.sha256()),
            encoded(ticket), encoded(key), encoded("测试 Mac".toByteArray()))
        val bleText = fields.joinToString(":")
        fun open(aad: String, receipt: ByteArray) = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, receipt, 0, 12))
            updateAAD(aad.toByteArray())
            doFinal(receipt, 12, receipt.size - 12)
        }
        fun reject(index: Int, value: String) {
            val changed = fields.toMutableList().apply { set(index, value) }.joinToString(":")
            check(runCatching { PairingWindow.fromMac(changed) }.isFailure)
        }
        reject(0, "GAQR1")
        reject(2, "127.0.0.1")
        reject(3, "49152")
        for (index in 4..6) {
            reject(index, encoded(ByteArray(32)))
            reject(index, fields[index].dropLast(1))
        }
        for (expiry in listOf(now - 1, now + 120_000)) {
            reject(5, encoded(ByteBuffer.wrap(ticket.copyOf()).putLong(expiry).array()))
        }
        for (name in listOf("", "bad\n", "bad\u202e", "bad\uDB40\uDC01", "测".repeat(22))) {
            reject(7, encoded(name.toByteArray()))
        }
        reject(7, encoded(byteArrayOf(-1)))

        for (prefix in listOf("B:00:0", "B:0:+0", "B:192.168.1.2:49152", "M:192.168.1.2:49152", "M:0:0", "b:0:0")) {
            check(runCatching { PairingWindow.fromMac(bleText.replace("B:0:0", prefix)) }.isFailure)
        }
        val ble = PairingWindow.fromMac(bleText)
        check(ble.mode == PairingWindow.Mode.QR && ble.supportsTransport(true))
        check(!ble.supportsTransport(false))
        check(ble.name == "测试 Mac" && ble.target?.length == 16)
        val salt = ByteArray(16) { it.toByte() }
        val base = checkNotNull(PairingWindow.bleMetadata(128, salt, pin))
        check(base.size == 54 && base.contentEquals(
            "GBL1".toByteArray() + byteArrayOf(0, -128) + salt + (salt + pin).sha256()))
        check(PairingWindow.bleMetadata(127, salt, pin) == null)
        check(PairingWindow.bleMetadata(256, salt, pin) == null)
        check(PairingWindow.bleMetadata(128, salt.copyOf(15), pin) == null)
        check(PairingWindow.bleMetadata(128, salt, pin.copyOf(96)) == null)
        check(PairingWindow.bleMetadata(128, salt, pin, ble) == null)
        ble.prepareBle(pin)
        check(runCatching { ble.prepareBle(pin) }.isFailure)
        val metadata = checkNotNull(PairingWindow.bleMetadata(128, salt, pin, ble))
        val receipt = metadata.copyOfRange(86, 215)
        check(metadata.contentEquals(base + (salt + ticket).sha256() + receipt))
        check(open(bleText, receipt).contentEquals(ByteArray(4) + pin))
        check(runCatching { open(bleText + " ", receipt) }.isFailure)
        metadata.fill(0)
        val nextSalt = ByteArray(16) { 5 }
        val next = checkNotNull(PairingWindow.bleMetadata(255, nextSalt, pin, ble))
        check(next.contentEquals("GBL1".toByteArray() + byteArrayOf(0, -1) + nextSalt +
            (nextSalt + pin).sha256() + (nextSalt + ticket).sha256() + receipt))
        check(ble.accepts(signingKey, ticket, "蓝牙") && !ble.accepts(signingKey, ticket, "127.0.0.1"))
        check(!ble.accepts(signingKey, key, "蓝牙") && !ble.accepts(ByteArray(65), ticket, "蓝牙"))
        check(Permission.entries.filter { ble.permits(it, known = false, overBluetooth = true) } == listOf(Permission.PAIR))
        check(Permission.entries.filter { ble.permits(it, known = true, overBluetooth = true) } == listOf(Permission.PAIR))
        check(!ble.permits(Permission.PAIR, known = true, overBluetooth = false))
        ble.clear()
        check(!ble.accepts(signingKey, ticket, "蓝牙") && PairingWindow.bleMetadata(128, salt, pin, ble) == null)

        fun handoff(saved: Boolean = true, permission: Permission = Permission.PRESENCE,
                    client: ByteArray = signingKey, source: String = PairingWindow.BLUETOOTH_PEER) =
            PairingWindow.canFinishForPresence(saved, signingKey, PairingWindow.BLUETOOTH_PEER, permission, client, source)
        check(handoff())
        check(Permission.entries.none { it.volumeFormat != null && handoff(permission = it) })
        check(!handoff(saved = false) && !handoff(permission = Permission.PAIR))
        check(!handoff(client = ByteArray(65)) && !handoff(source = "127.0.0.1"))
        val manual = PairingWindow.manual()
        check(manual.supportsTransport(true) && manual.supportsTransport(false))
        for (bluetooth in listOf(true, false)) {
            check(Permission.entries.filter { manual.permits(it, known = true, overBluetooth = bluetooth) } ==
                listOf(Permission.PAIR))
            check(Permission.entries.filter { manual.permits(it, known = false, overBluetooth = bluetooth) } ==
                if (bluetooth) emptyList() else listOf(Permission.PAIR))
        }
        check(base.contentEquals(PairingWindow.bleMetadata(128, salt, pin, manual)))
        check(manual.accepts(signingKey, "GrapheneAnchor/enroll".toByteArray().sha256(), "127.0.0.1"))
        check(!manual.acceptsSource("192.168.1.2") && !manual.accepts(signingKey, ticket, "127.0.0.1"))
    }
}

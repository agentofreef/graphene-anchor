package local.grapheneanchor.phone

import android.util.JsonReader
import android.util.JsonToken
import java.io.DataInputStream
import java.io.StringReader

internal class MacInfo private constructor(values: Map<String, String>, peer: String?) {
    val model = values["model"] ?: values["modelIdentifier"] ?: "Mac"
    val security = MacSecurity.from(values)
    val sections = layout.map { (section, fields) ->
        section to fields.filterNot { it.first in highlighted }.map { (key, label) ->
            label to (if (key == "peer") peer else values[key]).orEmpty().ifEmpty { "未知" }
        }
    }

    companion object {
        private val highlighted = setOf("secureBoot", "sip", "ssv")
        private val layout = listOf(
            "网络" to listOf(
                "peer" to "连接来源 IP", "ip" to "Mac IP", "mac" to "网卡 MAC 地址"
            ),
            "硬件与系统" to listOf(
                "model" to "型号", "modelIdentifier" to "型号标识符", "chip" to "芯片", "memory" to "内存",
                "bootVolume" to "启动磁盘", "serial" to "序列号", "osVersion" to "macOS", "fileVault" to "FileVault"
            ),
            "启动策略" to listOf(
                "firmware" to "固件版本", "bootUUID" to "启动 UUID", "secureBoot" to "安全启动",
                "sip" to "系统完整性保护", "ssv" to "签名系统宗卷", "ctrr" to "内核 CTRR",
                "bootArgs" to "启动参数过滤", "kernelExtensions" to "允许所有内核扩展",
                "userMDM" to "用户批准的优先 MDM 操作", "depMDM" to "DEP 批准的优先 MDM 操作"
            )
        )
        private val allowed = layout.flatMap { it.second }.map { it.first }.toSet() - "peer"

        fun read(input: DataInputStream, peer: String?): MacInfo {
            require(input.readByte() == 'N'.code.toByte() && input.readByte() == 'F'.code.toByte() &&
                input.readByte() == '1'.code.toByte())
            val size = input.readUnsignedShort()
            require(size in 1..4096)
            val json = ByteArray(size).also(input::readFully).decodeToString(throwOnInvalidSequence = true)
            return parse(json, peer)
        }

        private fun parse(json: String, peer: String?): MacInfo {
            var offset = 0
            while (offset < json.length) {
                if (json[offset++] != '\\') continue
                val escape = json[offset++]
                if (escape == 'u') {
                    repeat(4) { require(json[offset++] in "0123456789abcdefABCDEF") }
                } else require(escape in "\"\\/bfnrt")
            }
            val fields = mutableMapOf<String, String>()
            JsonReader(StringReader(json)).use { reader ->
                reader.beginObject()
                while (reader.hasNext()) {
                    val key = reader.nextName()
                    require(key in allowed && key !in fields && reader.peek() == JsonToken.STRING)
                    val value = reader.nextString()
                    require(value.isNotBlank() && value.encodeToByteArray(throwOnInvalidSequence = true).size <= 256)
                    require(value.none { it.isISOControl() || it.category == CharCategory.FORMAT ||
                        it.category == CharCategory.LINE_SEPARATOR || it.category == CharCategory.PARAGRAPH_SEPARATOR })
                    fields[key] = value
                }
                reader.endObject()
                require(fields.isNotEmpty() && reader.peek() == JsonToken.END_DOCUMENT)
            }
            return MacInfo(fields, peer)
        }

        fun selfCheck() {
            check(parse("""{"model":"QA\u0020Mac"}""", null).model == "QA Mac")
            for (invalid in listOf("""{"model":"\q"}""", """{"model":"\u00+1"}""", """{"model":"\u0000"}""",
                """{"model":"a","model":"b"}""", """{"peer":"fake"}""", """{"model":1}""", """{}""")) {
                check(runCatching { parse(invalid, null) }.isFailure)
            }
        }
    }
}

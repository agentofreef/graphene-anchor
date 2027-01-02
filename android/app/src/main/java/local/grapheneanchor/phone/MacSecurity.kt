package local.grapheneanchor.phone

// These are self-reported MacInfoCollector values for display only.
internal class MacSecurity private constructor(val checks: List<Check>) {
    enum class Status { PASSED, REDUCED, DISABLED, UNKNOWN }
    data class Check(val label: String, val value: String, val status: Status)

    val score = checks.count { it.status == Status.PASSED }

    companion object {
        fun from(values: Map<String, String>) = MacSecurity(listOf(
            secureBoot(values["secureBoot"]),
            protection("系统完整性保护", values["sip"]),
            protection("签名系统宗卷", values["ssv"])
        ))

        private fun secureBoot(level: String?): Check {
            val label = "安全启动"
            return when (level) {
                "Full Security", "完整安全性", "完整保安" -> Check(label, "完整", Status.PASSED)
                "Reduced Security", "降低安全性", "較低安全性", "較低保安" -> Check(label, "降低", Status.REDUCED)
                "Medium Security", "中等安全性", "中等保安" -> Check(label, "中等", Status.REDUCED)
                "Permissive Security", "宽松安全性", "寬鬆安全性", "寬鬆保安" -> Check(label, "宽松", Status.REDUCED)
                "No Security", "无安全性", "無安全性", "無保安" -> Check(label, "未开启", Status.DISABLED)
                else -> Check(label, "未知", Status.UNKNOWN)
            }
        }

        private fun protection(label: String, flag: String?): Check = when (flag) {
            "Enabled", "Yes", "已启用", "已啟用", "是" -> Check(label, "已开启", Status.PASSED)
            "Disabled", "No", "Disallowed", "已停用", "否", "被禁止", "不允許" -> Check(label, "未开启", Status.DISABLED)
            else -> Check(label, "未知", Status.UNKNOWN)
        }
    }
}

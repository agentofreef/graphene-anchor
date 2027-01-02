package local.grapheneanchor.phone

import local.grapheneanchor.phone.MacSecurity.Status
import org.junit.Assert.assertEquals
import org.junit.Test

class MacSecurityTest {
    @Test fun fullProtectionScoresThreeInDisplayOrder() {
        for (boot in listOf("Full Security", "完整安全性", "完整保安")) {
            for (enabled in listOf("Enabled", "Yes", "已启用", "已啟用", "是")) {
                val security = MacSecurity.from(mapOf("ssv" to enabled, "secureBoot" to boot, "sip" to enabled))
                assertEquals(listOf("安全启动", "系统完整性保护", "签名系统宗卷"), security.checks.map { it.label })
                assertEquals(listOf("完整", "已开启", "已开启"), security.checks.map { it.value })
                assertEquals(List(3) { Status.PASSED }, security.checks.map { it.status })
                assertEquals(3, security.score)
            }
        }
    }

    @Test fun reducedBootLevelsRemainDistinctAndDoNotScore() {
        val levels = mapOf(
            "降低" to listOf("Reduced Security", "降低安全性", "較低安全性", "較低保安"),
            "中等" to listOf("Medium Security", "中等安全性", "中等保安"),
            "宽松" to listOf("Permissive Security", "宽松安全性", "寬鬆安全性", "寬鬆保安")
        )
        for ((label, levelsForLabel) in levels) for (level in levelsForLabel) {
            val security = MacSecurity.from(mapOf("secureBoot" to level, "sip" to "是", "ssv" to "Enabled"))
            assertEquals(label, security.checks.first().value)
            assertEquals(Status.REDUCED, security.checks.first().status)
            assertEquals(2, security.score)
        }
    }

    @Test fun disabledSettingsAreDifferentFromMissingData() {
        for (boot in listOf("No Security", "无安全性", "無安全性", "無保安")) {
            for (flag in listOf("Disabled", "No", "Disallowed", "已停用", "否", "被禁止", "不允許")) {
                val security = MacSecurity.from(mapOf("secureBoot" to boot, "sip" to flag, "ssv" to flag))
                assertEquals(List(3) { "未开启" }, security.checks.map { it.value })
                assertEquals(List(3) { Status.DISABLED }, security.checks.map { it.status })
                assertEquals(0, security.score)
            }
        }
    }

    @Test fun incompleteReportsOnlyCountExplicitPasses() {
        val security = MacSecurity.from(mapOf("sip" to "Enabled", "ssv" to "No", "fileVault" to "开启"))
        assertEquals(listOf(Status.UNKNOWN, Status.PASSED, Status.DISABLED), security.checks.map { it.status })
        assertEquals(1, security.score)
    }

    @Test fun absentUnsupportedOrMisleadingValuesNeverScore() {
        for (report in listOf(
            emptyMap(),
            mapOf("ctrr" to "Enabled", "model" to "Full Security"),
            mapOf("secureBoot" to "No Full Security", "sip" to "Not Enabled", "ssv" to "未已启用"),
            mapOf("secureBoot" to "Full Security ", "sip" to "enabled", "ssv" to "Yes?"),
            mapOf("secureBoot" to "Enabled", "sip" to "完整保安", "ssv" to "Full Security")
        )) {
            val security = MacSecurity.from(report)
            assertEquals(List(3) { "未知" }, security.checks.map { it.value })
            assertEquals(List(3) { Status.UNKNOWN }, security.checks.map { it.status })
            assertEquals(0, security.score)
        }
    }
}

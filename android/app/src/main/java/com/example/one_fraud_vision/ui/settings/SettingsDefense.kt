package com.example.one_fraud_vision.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.KeyboardType
import com.example.one_fraud_vision.defense.DefenseState
import com.example.one_fraud_vision.ui.design.InputBox
import com.example.one_fraud_vision.ui.design.NoticeBox
import com.example.one_fraud_vision.ui.design.PressButton
import com.example.one_fraud_vision.ui.design.YiZhiSize
import com.example.one_fraud_vision.ui.design.YiZhiSpacing
import com.example.one_fraud_vision.ui.design.YiZhiTheme
import com.example.one_fraud_vision.ui.design.YiZhiType
import com.example.one_fraud_vision.ui.design.YzButtonKind
import com.example.one_fraud_vision.ui.design.YzButtonSize
import com.example.one_fraud_vision.ui.design.YzIcon
import com.example.one_fraud_vision.ui.design.YzIcons
import com.example.one_fraud_vision.ui.design.YzText
import com.example.one_fraud_vision.ui.design.yzTag

/**
 * 「主動防禦」一節的內容:說明、狀態、開關鈕(VPN 防護開著時停用並提示)、上游 DNS、165 黑名單資訊、私人 DNS 提醒。
 * [onToggle] 由外殼處理(開啟時要先取得系統的 VPN 授權)。
 */
@Composable
internal fun DefenseContent(
    state: SettingsUiState,
    defense: DefenseState,
    vpnActive: Boolean,
    onToggle: () -> Unit,
    onSaveDns: (String) -> Boolean,
) {
    val running = DefenseText.isRunning(defense)
    val colors = YiZhiTheme.colors
    YzText(DefenseText.DESCRIPTION, style = YiZhiType.body)
    Row(horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.m), verticalAlignment = Alignment.Top) {
        YzText("狀態", style = YiZhiType.label)
        YzText(
            DefenseText.status(defense),
            Modifier.weight(1f).testTag("settings_defense_status"),
            style = YiZhiType.bodyStrong,
        )
    }
    PressButton(
        text = DefenseText.toggleLabel(defense),
        onClick = onToggle,
        modifier = Modifier.fillMaxWidth().yzTag("settings_defense_toggle"),
        kind = if (running) YzButtonKind.Secondary else YzButtonKind.Primary,
        size = YzButtonSize.Primary,
        // VPN 防護開著時不能開主動防禦(Android 同時只能有一個 VPN);已在跑的仍可關
        enabled = running || !vpnActive,
        icon = { YzIcon(YzIcons.ShieldCheck, tint = if (running) colors.ink else colors.paper) },
    )
    if (vpnActive) {
        NoticeBox(VpnText.ACTIVE_NOTICE, Modifier.yzTag("settings_defense_vpn_notice"), title = VpnText.ACTIVE_NOTICE_TITLE)
    }
    UpstreamDnsField(saved = state.upstreamDns, onSave = onSaveDns)
    Row(horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.m), verticalAlignment = Alignment.Top) {
        YzIcon(YzIcons.List)
        YzText(state.blacklistInfo, Modifier.weight(1f).testTag("settings_blacklist_info"), style = YiZhiType.small)
    }
    NoticeBox(DefenseText.PRIVATE_DNS_NOTICE, Modifier.yzTag("settings_private_dns_notice"))
}

/** 上游 DNS 輸入框加「儲存」。不合法時顯示白話錯誤、不存;存成功顯示「已儲存」。改字後提示消失。 */
@Composable
private fun UpstreamDnsField(saved: String, onSave: (String) -> Boolean) {
    var text by rememberSaveable { mutableStateOf(saved) }
    var feedback by remember { mutableStateOf<Boolean?>(null) }
    Column(verticalArrangement = Arrangement.spacedBy(YiZhiSpacing.s)) {
        YzText("上游 DNS", style = YiZhiType.label)
        YzText("沒被擋下的網域會轉給這個 DNS 查詢，預設是 1.1.1.1。", style = YiZhiType.small)
        InputBox(
            value = text,
            onValueChange = {
                text = it
                feedback = null
            },
            modifier = Modifier.fillMaxWidth(),
            placeholder = "1.1.1.1",
            fieldModifier = Modifier.testTag("settings_dns_input"),
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
            minHeight = YiZhiSize.secondaryButton,
        )
        SmallButton(
            "儲存",
            onClick = {
                val ok = onSave(text)
                if (ok) text = text.trim()
                feedback = ok
            },
            modifier = Modifier.yzTag("settings_dns_save"),
        )
        feedback?.let { ok ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.s),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                YzIcon(if (ok) YzIcons.Check else YzIcons.Warning)
                YzText(
                    UpstreamDnsText.feedback(ok),
                    Modifier.weight(1f).testTag("settings_dns_feedback"),
                    style = YiZhiType.bodyStrong,
                )
            }
        }
    }
}

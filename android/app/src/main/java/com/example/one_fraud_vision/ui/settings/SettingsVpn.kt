package com.example.one_fraud_vision.ui.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.window.Dialog
import com.example.one_fraud_vision.defense.vpn.VpnState
import com.example.one_fraud_vision.ui.design.InfoTicket
import com.example.one_fraud_vision.ui.design.PressButton
import com.example.one_fraud_vision.ui.design.TicketRow
import com.example.one_fraud_vision.ui.design.YiZhiLine
import com.example.one_fraud_vision.ui.design.YiZhiShapes
import com.example.one_fraud_vision.ui.design.YiZhiSpacing
import com.example.one_fraud_vision.ui.design.YiZhiTheme
import com.example.one_fraud_vision.ui.design.YiZhiType
import com.example.one_fraud_vision.ui.design.YzButtonKind
import com.example.one_fraud_vision.ui.design.YzButtonSize
import com.example.one_fraud_vision.ui.design.YzIcon
import com.example.one_fraud_vision.ui.design.YzIcons
import com.example.one_fraud_vision.ui.design.YzText
import com.example.one_fraud_vision.ui.design.yzTag
import com.example.one_fraud_vision.ui.design.yzTagsAsResourceId

/**
 * 「VPN 防護」一節(對應 iOS VPNProtectionSection):說明、狀態表、開關鈕、移除鈕(先確認)。
 * [onToggle] 由外殼處理(開啟時要先取得系統的 VPN 授權)。
 */
@Composable
internal fun VpnContent(vpn: VpnState, onToggle: () -> Unit, onRemove: () -> Unit) {
    var confirmRemove by rememberSaveable { mutableStateOf(false) }
    val colors = YiZhiTheme.colors
    val transitioning = VpnText.isTransitioning(vpn)
    val connected = vpn == VpnState.Connected
    YzText(VpnText.DESCRIPTION, style = YiZhiType.body)
    InfoTicket(listOf(VpnText.statusRow(vpn)), Modifier.yzTag("settings_vpn_status"))
    PressButton(
        text = VpnText.primaryLabel(vpn),
        onClick = { if (!transitioning) onToggle() },
        modifier = Modifier.fillMaxWidth().yzTag("settings_vpn_toggle"),
        kind = if (connected) YzButtonKind.Secondary else YzButtonKind.Primary,
        size = YzButtonSize.Primary,
        enabled = !transitioning,
        icon = { YzIcon(YzIcons.ShieldCheck, tint = if (connected) colors.ink else colors.paper) },
    )
    if (vpn != VpnState.NotConfigured) {
        PressButton(
            text = "移除 VPN",
            onClick = { if (!transitioning) confirmRemove = true },
            modifier = Modifier.fillMaxWidth().yzTag("settings_vpn_remove"),
            kind = YzButtonKind.Secondary,
            size = YzButtonSize.Secondary,
            enabled = !transitioning,
            icon = { YzIcon(YzIcons.X) },
        )
    }
    if (confirmRemove) {
        Dialog(onDismissRequest = { confirmRemove = false }) {
            Column(
                modifier = Modifier
                    .yzTagsAsResourceId()
                    .fillMaxWidth()
                    .background(colors.paper, YiZhiShapes.notice)
                    .border(YiZhiLine.bold, colors.ink, YiZhiShapes.notice)
                    .padding(YiZhiSpacing.l),
                verticalArrangement = Arrangement.spacedBy(YiZhiSpacing.m),
            ) {
                YzText(VpnText.REMOVE_TITLE, style = YiZhiType.noticeTitle)
                YzText(VpnText.REMOVE_BODY, style = YiZhiType.body)
                PressButton(
                    text = "移除 VPN",
                    onClick = {
                        confirmRemove = false
                        onRemove()
                    },
                    modifier = Modifier.fillMaxWidth().yzTag("settings_vpn_remove_confirm"),
                    size = YzButtonSize.Secondary,
                )
                PressButton(
                    text = "取消",
                    onClick = { confirmRemove = false },
                    modifier = Modifier.fillMaxWidth().yzTag("settings_vpn_remove_cancel"),
                    kind = YzButtonKind.Secondary,
                    size = YzButtonSize.Secondary,
                )
            }
        }
    }
}

/** VPN 防護的文字(與 iOS 一致),純邏輯。 */
object VpnText {
    const val DESCRIPTION =
        "在實驗室 Wi-Fi 使用，所有網路流量會經過防詐過濾。第一次開啟時，手機會要求允許建立 VPN。開啟 VPN 防護會關閉主動防禦。"
    const val REMOVE_TITLE = "移除 VPN 防護？"
    const val REMOVE_BODY = "這會停止 VPN、移除手機上的設定，並通知防護服務取消此裝置的註冊。"
    const val ACTIVE_NOTICE_TITLE = "VPN 防護已開啟"
    const val ACTIVE_NOTICE = "VPN 已經使用專屬 DNS。請先關閉 VPN 防護，才能開啟主動防禦。"
    const val CONSENT_DENIED = "未允許 VPN，VPN 防護沒有開啟"

    fun isTransitioning(state: VpnState): Boolean = state == VpnState.Connecting || state == VpnState.Disconnecting

    fun primaryLabel(state: VpnState): String = when (state) {
        VpnState.Connected -> "關閉 VPN 防護"
        VpnState.Connecting -> "正在開啟 VPN 防護"
        VpnState.Disconnecting -> "正在關閉 VPN 防護"
        is VpnState.Failed -> if (state.tunnelUp) "關閉 VPN 防護" else "開啟 VPN 防護"
        VpnState.NotConfigured, VpnState.Disconnected -> "開啟 VPN 防護"
    }

    fun statusRow(state: VpnState): TicketRow = when (state) {
        VpnState.NotConfigured -> TicketRow("狀態", "未設定")
        VpnState.Disconnected -> TicketRow("狀態", "已關閉")
        VpnState.Connecting -> TicketRow("狀態", "連線中")
        VpnState.Connected -> TicketRow("狀態", "防護中", YzIcons.Check)
        VpnState.Disconnecting -> TicketRow("狀態", "關閉中")
        is VpnState.Failed -> TicketRow("狀態", state.message, YzIcons.X)
    }
}

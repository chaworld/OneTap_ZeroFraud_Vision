package com.example.one_fraud_vision.ui.design

import androidx.annotation.DrawableRes
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.example.one_fraud_vision.R

/** 設計包 24×24 線條圖示(res/drawable/yz_ui_*.xml),給 [YzIcon] 使用。 */
object YzIcons {
    val Photo = R.drawable.yz_ui_photo
    val QrCode = R.drawable.yz_ui_qr_code
    val Paste = R.drawable.yz_ui_paste
    val Mic = R.drawable.yz_ui_mic
    val ShieldCheck = R.drawable.yz_ui_shield_check
    val History = R.drawable.yz_ui_history
    val Gear = R.drawable.yz_ui_gear
    val ChevronLeft = R.drawable.yz_ui_chevron_left
    val ChevronRight = R.drawable.yz_ui_chevron_right
    val Share = R.drawable.yz_ui_share
    val Users = R.drawable.yz_ui_users
    val Flag = R.drawable.yz_ui_flag
    val List = R.drawable.yz_ui_list
    val Chat = R.drawable.yz_ui_chat
    val Calendar = R.drawable.yz_ui_calendar
    val DeviceLock = R.drawable.yz_ui_device_lock
    val Cloud = R.drawable.yz_ui_cloud
    val X = R.drawable.yz_ui_x
    val Check = R.drawable.yz_ui_check
    val Banknote = R.drawable.yz_ui_banknote
    val Question = R.drawable.yz_ui_question
    val Warning = R.drawable.yz_ui_warning
    val Info = R.drawable.yz_ui_info
    val Camera = R.drawable.yz_ui_camera

    /** 下載模型(雲加向下箭頭),對應 SF Symbols `icloud.and.arrow.down`。 */
    val CloudDownload = R.drawable.yz_ui_cloud_download

    /** 下拉選單的上下箭頭,對應 SF Symbols `chevron.up.chevron.down`。 */
    val ChevronsUpDown = R.drawable.yz_ui_chevrons_up_down
}

/**
 * 線條圖示:以 [tint] 單色上色。圖示尺寸固定,不隨字型縮放(STYLE_GUIDE §15)。
 * 裝飾用圖示 [contentDescription] 留 null,朗讀時會被略過。
 */
@Composable
fun YzIcon(
    @DrawableRes id: Int,
    modifier: Modifier = Modifier,
    size: Dp = 24.dp,
    tint: Color = YiZhiTheme.colors.ink,
    contentDescription: String? = null,
) {
    Image(
        painter = painterResource(id),
        contentDescription = contentDescription,
        modifier = modifier.size(size),
        colorFilter = ColorFilter.tint(tint),
    )
}

package com.example.one_fraud_vision.ui.instructions

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import com.example.one_fraud_vision.ui.design.BackBar
import com.example.one_fraud_vision.ui.design.LevelBadge
import com.example.one_fraud_vision.ui.design.NoticeBox
import com.example.one_fraud_vision.ui.design.RuleHeader
import com.example.one_fraud_vision.ui.design.YiZhiSpacing
import com.example.one_fraud_vision.ui.design.YiZhiType
import com.example.one_fraud_vision.ui.design.YzBadgeSize
import com.example.one_fraud_vision.ui.design.YzLevel
import com.example.one_fraud_vision.ui.design.YzScreen
import com.example.one_fraud_vision.ui.design.YzText
import com.example.one_fraud_vision.ui.design.spec

/** 使用說明的固定文案。 */
object InstructionsCopy {
    const val HOW_TO_CHECK =
        "在首頁貼上網址、簡訊或對話文字，或選一張截圖、掃 QR Code，再按「檢查」。也可以從其他 App 按「分享」，選「一指視界」。"
    const val NOT_FOUND_NOTICE = "資料庫查無紀錄時，不代表安全。"
    const val UNDETERMINED_NOTE = "無法判定:資料不足(例如圖片讀不出字),請補上清楚的截圖或直接貼上文字"
    const val DEFENSE =
        "在設定開啟「主動防禦」並允許 VPN，已知詐騙網站會在整支手機被擋下，被擋的網站會出現在紀錄。" +
            "手機若設了「私人 DNS」指定主機名稱，請改成自動或關閉，防護才會生效。"
}

/** 使用說明:怎麼檢查、看懂結果、主動防禦。沒有底部分頁列,返回回到設定。 */
@Composable
fun InstructionsScreen(onBack: () -> Unit) {
    YzScreen {
        Column(
            modifier = Modifier
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = YiZhiSpacing.gutter),
        ) {
            BackBar(backLabel = "設定", onBack = onBack, interceptSystemBack = true)
            YzText(
                "使用說明",
                Modifier.padding(top = YiZhiSpacing.s, bottom = YiZhiSpacing.l).testTag("instructions_page"),
                style = YiZhiType.pageTitle,
            )
            RuleHeader("怎麼檢查")
            Spacer(Modifier.height(YiZhiSpacing.l))
            YzText(InstructionsCopy.HOW_TO_CHECK, style = YiZhiType.body)
            Spacer(Modifier.height(YiZhiSpacing.section))
            RuleHeader("看懂結果")
            Spacer(Modifier.height(YiZhiSpacing.l))
            Column(verticalArrangement = Arrangement.spacedBy(YiZhiSpacing.m)) {
                listOf(YzLevel.SAFE, YzLevel.SUSPICIOUS, YzLevel.DANGER, YzLevel.UNDETERMINED).forEach { level ->
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(YiZhiSpacing.m),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        LevelBadge(level, size = YzBadgeSize.Record)
                        val line = if (level == YzLevel.UNDETERMINED) InstructionsCopy.UNDETERMINED_NOTE else level.spec.tagline
                        YzText(line, Modifier.weight(1f), style = YiZhiType.bodyStrong)
                    }
                }
                NoticeBox(text = "", title = InstructionsCopy.NOT_FOUND_NOTICE, modifier = Modifier.fillMaxWidth())
            }
            Spacer(Modifier.height(YiZhiSpacing.section))
            RuleHeader("主動防禦")
            Spacer(Modifier.height(YiZhiSpacing.l))
            YzText(InstructionsCopy.DEFENSE, style = YiZhiType.body)
            Spacer(Modifier.height(YiZhiSpacing.section))
        }
    }
}

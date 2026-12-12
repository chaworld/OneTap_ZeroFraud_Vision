package com.example.one_fraud_vision.ui.design

import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId

/**
 * 給按鈕、列這類可點元件加 testTag:同時把子節點合併成同一個無障礙節點,
 * 讓自動化測試用 resource-id 找得到、點得到,螢幕閱讀器也只讀一次。
 */
fun Modifier.yzTag(tag: String): Modifier = this.semantics(mergeDescendants = true) {}.testTag(tag)

/**
 * 放在每個視窗(主畫面、對話框、選單)的最外層:讓底下所有 testTag 對外顯示成 resource-id,
 * uiautomator 與其他自動化工具才找得到。
 */
@OptIn(ExperimentalComposeUiApi::class)
fun Modifier.yzTagsAsResourceId(): Modifier = this.semantics { testTagsAsResourceId = true }

/**
 * 給純版面的容器(例如原因清單)加 testTag,但不合併子節點:螢幕閱讀器仍然逐項朗讀。
 * 空的 contentDescription 讓這個節點會出現在無障礙樹裡,自動化測試才找得到。
 */
fun Modifier.yzMarker(tag: String): Modifier = this.semantics { contentDescription = "" }.testTag(tag)

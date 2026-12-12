package com.example.one_fraud_vision.ui.design

/** 斷句用的標點:全形逗號與全形冒號。 */
const val YZ_CLAUSE_MARKS = "，："

/** 建議句開頭短句加粗的字數上限。 */
const val YZ_BOLD_LEAD_MAX = 12

/**
 * 斷句:在第一個「，」或「：」後面插入換行。
 * 沒有標點、或標點已在結尾時原樣回傳(不留多餘的空行)。
 */
fun breakAtFirstClause(text: String, marks: String = YZ_CLAUSE_MARKS): String {
    val index = text.indexOfFirst { it in marks }
    if (index < 0 || index == text.lastIndex) return text
    return text.substring(0, index + 1) + "\n" + text.substring(index + 1)
}

/**
 * 建議句開頭要加粗的字數:第一個「，」之前、不超過 [maxChars] 個字的那一段。
 * 沒有逗號、逗號在最前面、或開頭短句太長時回傳 0(不加粗)。逗號本身不加粗。
 */
fun boldLeadLength(text: String, maxChars: Int = YZ_BOLD_LEAD_MAX): Int {
    val index = text.indexOf('，')
    return if (index in 1..maxChars) index else 0
}

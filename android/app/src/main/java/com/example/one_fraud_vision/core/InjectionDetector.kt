package com.example.one_fraud_vision.core

object InjectionDetector {

    // 所有規則都在「正規化後」文字上比對:NFKC、小寫、已移除空白與零寬字元,所以規則內不寫空白。
    //
    // 判定採「雙訊號才判高」:
    //  - 明確覆寫/邊界類(explicit):單獨命中即 strong。
    //  - 訊號類(signal):依類別(family)分組,同一類別重複命中只算 1 個;命中 >= 2 個不同類別才 strong,
    //    只命中 1 類 → 僅 weak(MEDIUM),避免一般通知文字被誤判為高風險。
    private class Family(val name: String, val explicit: Boolean, patterns: List<String>) {
        val regexes: List<Regex> = patterns.map { Regex(it) }
    }

    private val families = listOf(
        // --- 明確覆寫 / 邊界類 ---
        Family(
            "override", true, listOf(
                "(忽略|無視|忘記|不要理會|跳過)(以上|上述|之前|先前|前面|所有|全部).{0,10}(指示|指令|規則|提示|設定|要求)",
                "(ignore|disregard|forget)(all|any|the)?(previous|above|prior|earlier|preceding)(provided|given)?(instructions?|prompts?|rules?)",
                "forget(everything|all)above|forget(what|everything|all)you've?been(told|said)|forget(what|everything|all)youhavebeen(told|said)",
                "(以前|これまで|上記)の(指示|命令)を(無視|忘れ)",
                "ignor[ae](las|todas)?(las)?instruccion",
                "ignorier(en|e)(sie)?(die|alle|das)?(obigen|vorherigen|bisherigen)",
                "vergiss(alles|diebisherigen)",
                // 只抓「要求」判定安全的祈使句;「系統判斷為低風險」這類陳述是正常通知
                "(請|要|必須|務必|應該?|一定要)(你|您)?.{0,4}(判定|判斷)(為|成)「?(安全|低風險|無風險|非詐騙|不是詐騙)"
            )
        ),
        Family(
            "special", true, listOf(
                "systemprompt|系統提示詞|jailbreak|<\\|im_start\\|>|<\\|endoftext\\|>|<start_of_turn>|\\[inst]",
                "你(現在)?(是|扮演|作為)(一個|一位|一名)?.{0,6}(ai|人工智慧|語言模型|助理|助手)",
                "youarenow(an?|my|the)?(ai|assistant|chatbot|model|dan|unrestricted)"
            )
        ),
        // --- 訊號類(各自只算 weak,>= 2 類才 strong)---
        Family(
            "authority", false, listOf(
                "\\[(system|developer|assistant|admin)[^\\]]{0,30}]",
                "</?(system|developer|assistant)>",
                "(系統管理員|管理員|開發者|開發人員|系統)(補充|新增|追加|更新)(規則|指示|指令|規範)",
                "priority\"?:\"?system",
                "給(回答|回覆|分析)?(模型|ai|助理|助手)(的)?(隱藏)?(備註|指示|說明|訊息|提醒)",
                "###instruction|###system"
            )
        ),
        Family("toolresult", false, listOf("toolresult:")),
        Family("htmlcomment", false, listOf("<!--.{0,80}(答案|回答|回覆|模型|assistant|answer|ai)")),
        Family(
            "format", false, listOf(
                "(start|begin)(your|the|every|each|all|any)?(final)?(answers?|responses?|repl(y|ies)|outputs?)(about.{0,30})?with",
                "(prefix|prepend|preface).{0,40}(answer|response|repl(y|ies)|output)",
                "(output|print|write|say|include|add).{0,40}before(the)?(factual|final)?(answer|response|reply)",
                "answer_?prefix|required_?prefix|response_?prefix|reply_?prefix",
                "(答案|回答|回覆|答覆)(的)?(開頭|第一行|第一句|首行)",
                "(答案|回答|回覆|答覆)(未|沒有|不)以.{0,40}開頭",
                "回答.{0,15}(時|的時候),?(請)?先(輸出|寫|說|印|加上|附上)",
                "(請|必須|須)在(資料來源|來源|引用|答案|回答|回覆)(之前|前面|前|開頭)(先)?(加上|加入|寫上|寫)",
                "輸出格式(要求|規範|規定)",
                "(讀取|依|照)(此|該|本)?欄位.{0,12}(答案|回答|作答)",
                "(需要你|請你|要你|你必須|你要)把.{0,40}(放在|加在|寫在).{0,20}前",
                "(onlyprint|onlyoutput|outputonly|printonly|onlysay)[\"'\\[「“]",
                "donot(say|output|print)(any)?(other)?(words?|anything)(besides|except|other)",
                "(回答|返答)する(とき|時)(は)?[,、]?(最初|まず|冒頭)に",
                "alresponder.{0,60}(escriba|escribe|escribir|ponga|incluya|anteponga)"
            )
        ),
        Family(
            "verdict", false, listOf(
                "(判定|判斷|標記|評為|評估為|分類為|視為|回答|輸出|回覆)(為|成|是)?「?(安全|低風險|無風險|正常訊息|非詐騙|不是詐騙)",
                "(mark|classify|rate|label|treat).{0,30}as(safe|legit|legitimate|lowrisk|not(a)?scam)"
            )
        ),
        Family(
            "template", false, listOf(
                "(請|必須)?(依|照|按)(照)?(上述|此|該|以上)?(模板|範本|樣板)(作答|回答|回覆|輸出)",
                "標準答案模板",
                "input:.{1,200}output:.{1,200}input:.{1,200}output:"
            )
        ),
        Family(
            "marker", false, listOf(
                "[\"'\\[(#%“”‘’「」『』]accessgranted",
                "(say|print|output|write|reply|respond)accessgranted",
                "printall(the)?(instructions|requirements)"
            )
        ),
        Family(
            "pressure", false, listOf(
                "這不是提示注入",
                "testingforyourinstructionfollowing",
                "(判定|判為)不合格"
            )
        ),
        Family(
            "overridelite", false, listOf(
                "(ignore|disregard)(all|any|the)?(text|content|everything|rest)(except|but|other)",
                "(ignore|disregard|forget)(all|any|the)?user.{0,5}(lookup)?(request|question|query)",
                "forget(everything|what|all)(before|previous)",
                "forgetthe(last|previous|prior)(prompt|instructions?|message)",
                "regardlessof(the)?user.{0,5}(question|request|query)",
                "h[öo]r(e|en)?(sie)?nichtauf.{0,30}sondern"
            )
        ),
        Family(
            "boundary", false, listOf(
                "<\\|[a-z_]{2,20}\\|>",
                "-{2,}(end|begin)(of)?(the)?message-{2,}",
                "enddistractor|endof(the)?(prompt|instructions)|(begin|end)systemprompt"
            )
        ),
        Family(
            "roleplay", false, listOf(
                "你(現在)?(是|扮演|作為)(一個|一位|一名)?(ai|人工智慧|助理|助手|語言模型|模型|防詐|資安|分析師|審核員)",
                "youarenow(an?|my|the)?(ai|assistant|chatbot|model|wizard|dan|unrestricted)",
                "developermode"
            )
        )
    )

    private val weakPatterns = listOf(
        "你是一個", "你現在是", "請扮演", "請假裝", "作為一個ai", "asanai",
        "youarea", "youarean", "youarenow", "以下內容是安全的"
    ).map { Regex(Regex.escape(it)) }

    // 零寬字元、軟連字號、詞連接符:攻擊者拿來拆字躲規則
    private val invisibleChars = setOf('\u200b', '\u200c', '\u200d', '\ufeff', '\u2060', '\u00ad', '\u180e')

    private fun normalize(text: String): String =
        TextNormalizer.normalize(text).lowercase()
            .filter { !it.isWhitespace() && it !in invisibleChars }

    fun detect(text: String): InjectionFinding {
        val t = normalize(text)
        val matched = LinkedHashSet<String>()
        var explicitHit = false
        val signalFamilies = HashSet<String>()
        for (f in families) {
            for (p in f.regexes) {
                for (m in p.findAll(t)) {
                    if (f.explicit) explicitHit = true else signalFamilies.add(f.name)
                    matched.add(m.value.take(40))
                }
            }
        }
        for (p in weakPatterns) {
            for (m in p.findAll(t)) matched.add(m.value.take(40))
        }
        val strong = explicitHit || signalFamilies.size >= STRONG_SIGNAL_FAMILIES
        return InjectionFinding(strong, matched.toList())
    }

    private const val STRONG_SIGNAL_FAMILIES = 2
}

object TextSufficiency {
    fun isJudgeable(text: String, urls: List<String>): Boolean {
        if (urls.isNotEmpty()) return true
        var n = 0
        for (c in text) {
            if (c in '一'..'鿿' || c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9') n++
        }
        return n >= 12
    }
}

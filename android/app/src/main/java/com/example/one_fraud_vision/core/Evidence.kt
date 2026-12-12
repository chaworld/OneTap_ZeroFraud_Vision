package com.example.one_fraud_vision.core

/**
 * 地端證據的強度。[wire] 是上雲時 ruleHits.severity 的字面值。GAP = 證據缺口(資料不足或品質不夠),不是風險訊號。
 * HIGH 只給話術規則([ScamPatternHit.toEvidence]),與 MEDIUM 一起對齊 iOS RuleHitSummary.severity 的 high/medium。
 */
enum class EvidenceStrength(val wire: String) {
    STRONG("strong"), HIGH("high"), MEDIUM("medium"), WEAK("weak"), GAP("gap")
}

/**
 * 一筆地端證據標記。[id] 與 [category] 是固定字面值(見 [LocalEvidence.Companion];話術規則用規則表的 id 與類別名,
 * 見 [ScamPatternMatcher]),不含使用者原文。
 */
data class LocalEvidence(val id: String, val category: String, val strength: EvidenceStrength) {
    companion object {
        val BLACKLIST_HIT = LocalEvidence("bl.hit", "blacklist", EvidenceStrength.STRONG)
        val INJECTION_STRONG = LocalEvidence("inj.strong", "injection", EvidenceStrength.STRONG)
        val INJECTION_WEAK = LocalEvidence("inj.weak", "injection", EvidenceStrength.MEDIUM)
        val IMPERSONATION_HIT = LocalEvidence("imp.hit", "impersonation", EvidenceStrength.MEDIUM)
        val LOOKALIKE_DOMAIN = LocalEvidence("lookalike.hit", "lookalike", EvidenceStrength.MEDIUM)
        val QR_URL = LocalEvidence("qr.url", "qr", EvidenceStrength.WEAK)
        val OCR_LOW_CONFIDENCE = LocalEvidence("ocr.lowconf", "ocr", EvidenceStrength.GAP)
        val INPUT_INSUFFICIENT = LocalEvidence("input.insufficient", "input", EvidenceStrength.GAP)
        val VISION_FAILED = LocalEvidence("vision.failed", "vision", EvidenceStrength.GAP)
    }
}

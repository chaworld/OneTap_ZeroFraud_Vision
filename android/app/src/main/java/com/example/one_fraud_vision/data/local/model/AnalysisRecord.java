package com.example.one_fraud_vision.data.local.model;

import androidx.room.Entity;
import androidx.room.PrimaryKey;

@Entity(tableName = "analysis_history")
public class AnalysisRecord {

    @PrimaryKey(autoGenerate = true)
    public int id;

    /** 遮蔽後文字的前 100 字(舊欄位,供歷史列表顯示)。 */
    public String originalInput;
    /** 低 / 中 / 高。 */
    public String finalRating;
    /** 舊欄位,不再使用,固定存空字串。 */
    public String htmlReport;
    public long timestamp;

    public String riskLevel;
    public String maskedText;
    /** 以 \n 連接。 */
    public String reasons;
    public String scamType;
    public String advice;
    public String source;
    public String decidedBy;
    public String modelName;
    /** 以 \n 連接。 */
    public String notes;
    /** 給使用者看的一句結論;舊紀錄為 null。 */
    public String conclusion;
    /** 「現在該怎麼做」清單,以換行連接;舊紀錄為 null。 */
    public String actions;
    /** 分析對象:第一個網址、「截圖 N 張」、「文字訊息」,或被攔截的網域;舊紀錄為 null。 */
    public String target;

    public AnalysisRecord(String originalInput, String finalRating, String htmlReport, long timestamp) {
        this.originalInput = originalInput;
        this.finalRating = finalRating;
        this.htmlReport = htmlReport;
        this.timestamp = timestamp;
    }
}

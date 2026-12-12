package com.example.one_fraud_vision.data.local.model;

import androidx.room.Entity;
import androidx.room.Ignore;
import androidx.room.Index;
import androidx.room.PrimaryKey;

@Entity(tableName = "scam_urls", indices = {@Index(value = {"url"}, unique = true)})
public class ScamUrl {

    @PrimaryKey(autoGenerate = true)
    public int id;

    public String url;

    /** 165 資料集 nid("160055" / "176455" / "165027");舊版資料為 null,視為 160055。 */
    public String source;

    /** 站名(含來源前綴,例如「【停止解析】假投資」);可為 null。 */
    public String siteName;

    public ScamUrl(String url) {
        this.url = url;
    }

    @Ignore
    public ScamUrl(String url, String source, String siteName) {
        this.url = url;
        this.source = source;
        this.siteName = siteName;
    }
}

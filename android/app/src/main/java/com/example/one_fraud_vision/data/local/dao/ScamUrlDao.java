package com.example.one_fraud_vision.data.local.dao;

import androidx.room.Dao;
import androidx.room.Insert;
import androidx.room.OnConflictStrategy;
import androidx.room.Query;
import androidx.room.Transaction;

import com.example.one_fraud_vision.data.local.model.ScamUrl;

import java.util.List;

@Dao
public abstract class ScamUrlDao {

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    public abstract void insertAll(List<ScamUrl> urls);

    /** 以 url 為鍵新增或覆蓋(url 有唯一索引)。 */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    public abstract void upsertAll(List<ScamUrl> urls);

    /** 依 url 排序的下一頁(url 大於 :after),重建名單時分頁讀取用。 */
    @Query("SELECT * FROM scam_urls WHERE url > :after ORDER BY url LIMIT :limit")
    public abstract List<ScamUrl> pageAfter(String after, int limit);

    @Query("SELECT * FROM scam_urls WHERE url IN (:urls)")
    public abstract List<ScamUrl> findRows(List<String> urls);

    @Query("DELETE FROM scam_urls WHERE url IN (:urls)")
    public abstract void deleteByUrls(List<String> urls);

    @Query("DELETE FROM scam_urls")
    public abstract void clearAll();

    @Query("SELECT url FROM scam_urls WHERE url IN (:candidates)")
    public abstract List<String> findExisting(List<String> candidates);

    /**
     * 區間查詢:url 落在 [lo, hi) 之間。帶路徑的條目(例如 "925116.top/index")撈不到是因為 {@link #findExisting}
     * 只做 host 精確比對;對每個 host 以 lo = "host/"、hi = "host0" 查("0" 緊接在 "/" 之後,所以區間剛好是以 "host/" 開頭的條目),
     * 可以走 url 唯一索引。
     */
    @Query("SELECT url FROM scam_urls WHERE url >= :lo AND url < :hi")
    public abstract List<String> findInRange(String lo, String hi);

    @Query("SELECT url FROM scam_urls WHERE url LIKE 're:%'")
    public abstract List<String> regexEntries();

    /** 純網域條目(不含路徑、不含 re: 正規表示式),供 DNS 層黑名單載入記憶體。 */
    @Query("SELECT url FROM scam_urls WHERE url NOT LIKE 're:%' AND url NOT LIKE '%/%'")
    public abstract List<String> hostOnlyEntries();

    @Query("SELECT COUNT(*) FROM scam_urls")
    public abstract int count();

    @Transaction
    public void replaceAll(List<ScamUrl> urls) {
        clearAll();
        insertAll(urls);
    }
}

package com.example.one_fraud_vision.data.local.dao;

import androidx.room.Dao;
import androidx.room.Insert;
import androidx.room.OnConflictStrategy;
import androidx.room.Query;

import com.example.one_fraud_vision.data.local.model.LocalBlockedHost;

import java.util.List;

@Dao
public abstract class LocalBlockedHostDao {

    @Query("DELETE FROM local_blocked_hosts WHERE expiresAt <= :now")
    public abstract void deleteExpired(long now);

    /** host 有唯一索引:已存在的整列被取代,等同更新 addedAt 與 expiresAt。 */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    public abstract void upsert(LocalBlockedHost host);

    @Query("SELECT host FROM local_blocked_hosts WHERE host IN (:keys) AND expiresAt > :now")
    public abstract List<String> activeHosts(List<String> keys, long now);

    @Query("SELECT COUNT(*) FROM local_blocked_hosts")
    public abstract int count();
}

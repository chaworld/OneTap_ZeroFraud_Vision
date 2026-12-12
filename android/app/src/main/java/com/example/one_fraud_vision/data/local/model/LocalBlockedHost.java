package com.example.one_fraud_vision.data.local.model;

import androidx.annotation.NonNull;
import androidx.room.Entity;
import androidx.room.Ignore;
import androidx.room.Index;
import androidx.room.PrimaryKey;

/** 雲端判定為詐騙的網域,在本機保存到 expiresAt(毫秒)為止。 */
@Entity(tableName = "local_blocked_hosts", indices = {@Index(value = {"host"}, unique = true)})
public class LocalBlockedHost {

    @PrimaryKey(autoGenerate = true)
    public int id;

    @NonNull
    public String host;

    public long addedAt;

    public long expiresAt;

    public LocalBlockedHost(@NonNull String host, long addedAt, long expiresAt) {
        this.host = host;
        this.addedAt = addedAt;
        this.expiresAt = expiresAt;
    }
}

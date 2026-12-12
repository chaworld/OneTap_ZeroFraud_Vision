package com.example.one_fraud_vision.data.local;

import android.content.Context;

import androidx.room.Database;
import androidx.room.Room;
import androidx.room.RoomDatabase;
import androidx.room.migration.Migration;
import androidx.sqlite.db.SupportSQLiteDatabase;

import androidx.annotation.NonNull;

import com.example.one_fraud_vision.data.local.dao.AnalysisRecordDao;
import com.example.one_fraud_vision.data.local.dao.LocalBlockedHostDao;
import com.example.one_fraud_vision.data.local.dao.ScamUrlDao;
import com.example.one_fraud_vision.data.local.model.AnalysisRecord;
import com.example.one_fraud_vision.data.local.model.LocalBlockedHost;
import com.example.one_fraud_vision.data.local.model.ScamUrl;

@Database(entities = {AnalysisRecord.class, ScamUrl.class, LocalBlockedHost.class}, version = 4, exportSchema = false)
public abstract class AppDatabase extends RoomDatabase {

    public abstract AnalysisRecordDao analysisRecordDao();
    public abstract ScamUrlDao scamUrlDao();
    public abstract LocalBlockedHostDao localBlockedHostDao();

    private static final String[] V2_COLUMNS = {
            "riskLevel", "maskedText", "reasons", "scamType", "advice", "source", "decidedBy", "modelName", "notes"
    };

    static final Migration MIGRATION_1_2 = new Migration(1, 2) {
        @Override
        public void migrate(@NonNull SupportSQLiteDatabase db) {
            for (String column : V2_COLUMNS) {
                db.execSQL("ALTER TABLE analysis_history ADD COLUMN " + column + " TEXT");
            }
        }
    };

    static final Migration MIGRATION_2_3 = new Migration(2, 3) {
        @Override
        public void migrate(@NonNull SupportSQLiteDatabase db) {
            db.execSQL("ALTER TABLE analysis_history ADD COLUMN conclusion TEXT");
            db.execSQL("ALTER TABLE analysis_history ADD COLUMN actions TEXT");
            db.execSQL("ALTER TABLE analysis_history ADD COLUMN target TEXT");
        }
    };

    /** 既有 scam_urls 資料保留(只加欄位);新增雲端回傳網域表。語句須與 Room 對實體產生的結構一致。 */
    static final Migration MIGRATION_3_4 = new Migration(3, 4) {
        @Override
        public void migrate(@NonNull SupportSQLiteDatabase db) {
            db.execSQL("ALTER TABLE scam_urls ADD COLUMN source TEXT");
            db.execSQL("ALTER TABLE scam_urls ADD COLUMN siteName TEXT");
            db.execSQL("CREATE TABLE IF NOT EXISTS local_blocked_hosts ("
                    + "id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, "
                    + "host TEXT NOT NULL, "
                    + "addedAt INTEGER NOT NULL, "
                    + "expiresAt INTEGER NOT NULL)");
            db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_local_blocked_hosts_host "
                    + "ON local_blocked_hosts (host)");
        }
    };

    private static volatile AppDatabase INSTANCE;

    public static AppDatabase getDatabase(final Context context) {
        if (INSTANCE == null) {
            synchronized (AppDatabase.class) {
                if (INSTANCE == null) {
                    INSTANCE = Room.databaseBuilder(context.getApplicationContext(),
                            AppDatabase.class, "security_database")
                            .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4)
                            .build();
                }
            }
        }
        return INSTANCE;
    }
}

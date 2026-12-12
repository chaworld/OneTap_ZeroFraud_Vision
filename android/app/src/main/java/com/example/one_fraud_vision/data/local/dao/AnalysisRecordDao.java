package com.example.one_fraud_vision.data.local.dao;

import androidx.room.Dao;
import androidx.room.Insert;
import androidx.room.Query;

import com.example.one_fraud_vision.data.local.model.AnalysisRecord;

import java.util.List;

@Dao
public interface AnalysisRecordDao {

    @Insert
    long insert(AnalysisRecord record);

    @Query("SELECT * FROM analysis_history ORDER BY timestamp DESC LIMIT 10")
    List<AnalysisRecord> getRecentRecords();

    @Query("SELECT * FROM analysis_history ORDER BY timestamp DESC LIMIT :limit")
    List<AnalysisRecord> getRecords(int limit);

    @Query("DELETE FROM analysis_history")
    void deleteAll();

    @Query("SELECT * FROM analysis_history WHERE source = :source AND target = :target ORDER BY timestamp DESC LIMIT 1")
    AnalysisRecord getLatestBySourceAndTarget(String source, String target);

    @Query("SELECT * FROM analysis_history WHERE id = :id")
    AnalysisRecord getById(long id);

    @Query("DELETE FROM analysis_history WHERE id NOT IN (SELECT id FROM analysis_history ORDER BY timestamp DESC LIMIT 10)")
    void trimHistory();
}

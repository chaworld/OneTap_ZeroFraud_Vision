package com.example.one_fraud_vision.worker

import android.content.Context
import android.util.Log
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.example.one_fraud_vision.data.BlacklistRepository
import com.example.one_fraud_vision.defense.DefenseController
import kotlinx.coroutines.CancellationException

/**
 * 每日執行一次;實際下載哪些來源由 [BlacklistRepository.refresh165] 依各來源的更新間隔
 * (160055 每 30 天、176455 與 165027 每 24 小時,失敗冷卻 1 小時)判斷。
 */
class ScamUrlUpdateWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {

    override suspend fun doWork(): Result {
        return try {
            val outcome = BlacklistRepository(applicationContext).refresh165()
            if (outcome.rebuilt) {
                DefenseController.reloadBlocklist(applicationContext)
                Log.d(TAG, "165 名單已重建")
            }
            if (outcome.populated) Result.success() else Result.retry()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Log.w(TAG, "165 名單更新失敗", e)
            Result.retry()
        }
    }

    private companion object {
        const val TAG = "ScamUrlUpdateWorker"
    }
}

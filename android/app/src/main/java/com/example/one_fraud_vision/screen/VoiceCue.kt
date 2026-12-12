package com.example.one_fraud_vision.screen

import android.content.Context
import android.media.AudioAttributes
import android.speech.tts.TextToSpeech
import android.util.Log
import java.util.Locale

/**
 * 觸發時代替 Gemini 說一句「正在幫您分析」。
 *
 * Android 不讓一般 App 靜音 Gemini 的助理聲道(STREAM_ASSISTANT 調音量會被忽略,實機確認),
 * 所以由使用者自己把助理聲道關成靜音,這裡用系統 TTS 補一句提示。
 * 走無障礙聲道:媒體音量為 0 時也聽得到,且不受助理聲道靜音影響。
 */
class VoiceCue(context: Context) {

    @Volatile private var ready = false
    private var tts: TextToSpeech? = null

    init {
        tts = TextToSpeech(context.applicationContext) { status ->
            val engine = tts ?: return@TextToSpeech
            if (status != TextToSpeech.SUCCESS) {
                Log.w(TAG, "TTS init failed: $status")
                return@TextToSpeech
            }
            val lang = engine.setLanguage(Locale.TAIWAN)
            if (lang == TextToSpeech.LANG_MISSING_DATA || lang == TextToSpeech.LANG_NOT_SUPPORTED) {
                Log.w(TAG, "zh-TW voice unavailable: $lang")
            }
            engine.setAudioAttributes(
                AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_ASSISTANCE_ACCESSIBILITY)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                    .build()
            )
            ready = true
        }
    }

    fun speak(text: String) {
        if (!ready) {
            Log.w(TAG, "TTS not ready, skip cue")
            return
        }
        tts?.speak(text, TextToSpeech.QUEUE_FLUSH, null, UTTERANCE_ID)
    }

    fun shutdown() {
        ready = false
        tts?.shutdown()
        tts = null
    }

    private companion object {
        const val TAG = "VoiceCue"
        const val UTTERANCE_ID = "screen_analysis_cue"
    }
}

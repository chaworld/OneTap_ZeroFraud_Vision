package com.example.one_fraud_vision.llm

/** 實際要用的後端、顯示字串,以及是否要把偏好永久改成 CPU。 */
data class BackendDecision(val backend: BackendChoice, val label: String, val persistCpu: Boolean)

const val LABEL_CPU_AFTER_CRASH = "CPU(GPU 初始化崩潰後自動改用)"
const val LABEL_CPU_NO_OPENCL = "CPU(裝置無 OpenCL)"

private val OPENCL_DIRS = listOf("/vendor/lib64", "/system/lib64", "/system/vendor/lib64")
private val OPENCL_NAMES = listOf("libOpenCL.so", "libOpenCL-pixel.so", "libOpenCL-car.so")

/** 裝置上是否存在任何常見的 OpenCL 函式庫;檔案存在與否由 [exists] 提供,方便 JVM 測試。 */
fun hasOpenClLibrary(exists: (String) -> Boolean): Boolean =
    OPENCL_DIRS.any { dir -> OPENCL_NAMES.any { name -> exists("$dir/$name") } }

/**
 * 決定這次載入實際用哪個後端。
 * - 偏好 CPU:一律 CPU。
 * - 偏好 GPU 且哨兵旗標還在:上次 GPU 初始化把 process 弄死了 → CPU,並永久改偏好為 CPU。
 * - 偏好 GPU 且裝置沒有 OpenCL:直接 CPU(不改偏好)。
 * - 其餘:GPU。
 */
fun decideBackend(preferred: BackendChoice, openClAvailable: Boolean, gpuCrashSentinelPresent: Boolean): BackendDecision =
    when {
        preferred == BackendChoice.CPU -> BackendDecision(BackendChoice.CPU, "CPU", false)
        gpuCrashSentinelPresent -> BackendDecision(BackendChoice.CPU, LABEL_CPU_AFTER_CRASH, true)
        !openClAvailable -> BackendDecision(BackendChoice.CPU, LABEL_CPU_NO_OPENCL, false)
        else -> BackendDecision(BackendChoice.GPU, "GPU", false)
    }

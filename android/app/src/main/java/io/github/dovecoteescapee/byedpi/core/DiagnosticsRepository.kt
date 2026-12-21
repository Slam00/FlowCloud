package io.github.dovecoteescapee.byedpi.core

import android.content.Context
import android.os.Build
import io.github.dovecoteescapee.byedpi.BuildConfig
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/**
 * Bounded, async diagnostic log store (adapted from usque-app's AndroidLogStore):
 * all disk writes run off the caller's thread on a single dedicated writer thread
 * so Main thread callers never risk ANRs, and [read] supports privacy redaction.
 */
object DiagnosticsRepository {
    private const val FILE_NAME = "flowcloud-diagnostics.log"
    private const val PREVIOUS_FILE_NAME = "flowcloud-diagnostics.previous.log"
    private const val MAX_FILE_BYTES = 512 * 1024L
    private const val QUEUE_CAPACITY = 256
    private val lock = Any()

    private val writerExecutor = ThreadPoolExecutor(
        1, 1, 0L, TimeUnit.MILLISECONDS,
        ArrayBlockingQueue(QUEUE_CAPACITY),
        { task -> Thread(task, "FlowCloud-Diagnostics").apply { isDaemon = true } },
        ThreadPoolExecutor.DiscardOldestPolicy(),
    )

    private val HOST_PATTERN = Regex("""(host=)([^\s,;]+)""")
    private val TARGET_IP_PATTERN = Regex("""(target=)(\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-fA-F:]+\])(:\d+)?""")

    fun beginSession(context: Context, transport: String) {
        val appContext = context.applicationContext
        val header = buildString {
            appendLine("${timestamp()} FlowCloud ${BuildConfig.VERSION_NAME}")
            appendLine("${timestamp()} Device: ${Build.MANUFACTURER} ${Build.MODEL}; Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
            appendLine("${timestamp()} Requested transport: $transport")
        }
        writerExecutor.execute {
            synchronized(lock) {
                runCatching {
                    val current = file(appContext)
                    if (current.exists()) {
                        runCatching { current.copyTo(File(appContext.filesDir, PREVIOUS_FILE_NAME), overwrite = true) }
                    }
                    current.writeText(header)
                }
            }
        }
    }

    fun append(context: Context, source: String, message: String) {
        if (message.isBlank()) return
        val appContext = context.applicationContext
        val ts = timestamp()
        val formatted = message.lineSequence()
            .filter { it.isNotBlank() }
            .joinToString(separator = "\n", postfix = "\n") { line ->
                if (line.matches(Regex("^\\d{4}-\\d{2}-\\d{2} .*"))) line
                else "$ts $source: $line"
            }
        writerExecutor.execute {
            synchronized(lock) {
                runCatching {
                    val target = file(appContext)
                    trimIfNeeded(target)
                    target.appendText(formatted)
                }
            }
        }
    }

    fun append(context: Context, source: String, error: Throwable) {
        val trace = StringWriter().also { writer ->
            error.printStackTrace(PrintWriter(writer))
        }.toString()
        append(context, source, trace)
    }

    fun clear(context: Context) {
        val appContext = context.applicationContext
        writerExecutor.execute {
            synchronized(lock) {
                runCatching { file(appContext).delete() }
                runCatching { File(appContext.filesDir, PREVIOUS_FILE_NAME).delete() }
            }
        }
    }

    fun read(context: Context, redact: Boolean = true): String {
        val appContext = context.applicationContext
        // Flush any queued async writes before reading.
        val barrier = CountDownLatch(1)
        runCatching {
            writerExecutor.execute { barrier.countDown() }
            barrier.await(1, TimeUnit.SECONDS)
        }
        val raw = synchronized(lock) {
            buildString {
                val previous = File(appContext.filesDir, PREVIOUS_FILE_NAME)
                if (previous.exists()) {
                    appendLine("--- Previous FlowCloud session ---")
                    append(previous.readText())
                    appendLine()
                }
                val current = file(appContext)
                appendLine("--- Current FlowCloud session ---")
                if (current.exists()) append(current.readText()) else appendLine("No internal diagnostics were recorded.")
            }
        }
        return if (redact) redactSensitive(raw) else raw
    }

    internal fun redactSensitive(text: String): String =
        text.replace(HOST_PATTERN, "$1<redacted>")
            .replace(TARGET_IP_PATTERN, "$1<redacted>$3")

    private fun file(context: Context) = File(context.filesDir, FILE_NAME)

    private fun trimIfNeeded(target: File) {
        if (!target.exists() || target.length() <= MAX_FILE_BYTES) return
        val tail = target.readText().takeLast((MAX_FILE_BYTES / 2).toInt())
        target.writeText("${timestamp()} Diagnostics truncated to the newest entries.\n$tail")
    }

    private fun timestamp(): String =
        SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US).format(Date())
}

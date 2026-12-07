package com.pmoha1.ghostroot_app

import android.util.Base64
import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit

data class ShellResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String,
) {
    val ok: Boolean get() = exitCode == 0
}

enum class RootProvider(val id: String, val displayName: String) {
    MAGISK("magisk", "Magisk"),
    KERNELSU("kernelsu", "KernelSU"),
    APATCH("apatch", "APatch"),
    UNKNOWN("unknown", "Root (SU)"),
    NONE("none", "Unrooted"),
}

data class DeviceRootInfo(
    val rootGranted: Boolean,
    val provider: RootProvider,
    val providerVersion: String,
    val model: String,
    val device: String,
    val androidRelease: String,
    val sdkInt: Int,
    val selinux: String,
    val vbmetaDigest: String,
)

object RootShell {
    private val IDENTIFIER_RE = Regex("^[A-Za-z0-9._:]+$")
    private const val PATH_PREFIX =
        "export PATH=\"/data/adb/ksu/bin:/data/adb/ap/bin:/debug_ramdisk:/sbin:/system/bin:/system/xbin:\$PATH\"\n"

    fun validateIdentifier(value: String): String {
        val trimmed = value.trim()
        require(trimmed.isNotEmpty() && IDENTIFIER_RE.matches(trimmed)) {
            "Invalid Android identifier: $value"
        }
        return trimmed
    }

    fun shQuote(value: String): String = "'${value.replace("'", "'\\''")}'"

    fun hasRoot(): Boolean {
        val res = execSu("id -u", timeoutMs = 4500L)
        return res.ok && res.stdout.trim() == "0"
    }

    fun execSu(script: String, timeoutMs: Long = 20000L): ShellResult {
        return try {
            val process = ProcessBuilder("su").start()
            val outBuf = StringBuilder()
            val errBuf = StringBuilder()

            val outThread = Thread {
                BufferedReader(InputStreamReader(process.inputStream)).useLines { lines ->
                    lines.forEach { outBuf.appendLine(it) }
                }
            }
            val errThread = Thread {
                BufferedReader(InputStreamReader(process.errorStream)).useLines { lines ->
                    lines.forEach { errBuf.appendLine(it) }
                }
            }
            outThread.start()
            errThread.start()

            process.outputStream.bufferedWriter().use { writer ->
                writer.write(PATH_PREFIX)
                writer.write(script)
                if (!script.endsWith("\n")) writer.write("\n")
                writer.write("exit \$?\n")
                writer.flush()
            }

            val finished = process.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            if (!finished) {
                process.destroyForcibly()
                outThread.join(500)
                errThread.join(500)
                return ShellResult(124, outBuf.toString(), "Command timed out after ${timeoutMs}ms\n${errBuf}")
            }
            outThread.join(1000)
            errThread.join(1000)
            ShellResult(process.exitValue(), outBuf.toString(), errBuf.toString())
        } catch (exc: Exception) {
            ShellResult(127, "", exc.message ?: exc.javaClass.simpleName)
        }
    }

    fun readRootFile(remotePath: String): String? {
        val q = shQuote(remotePath)
        val res = execSu("[ -r $q ] && base64 $q | tr -d '\\r\\n'")
        if (!res.ok) return null
        val b64 = res.stdout.trim()
        if (b64.isEmpty()) return ""
        return try {
            String(Base64.decode(b64, Base64.DEFAULT), Charsets.UTF_8)
        } catch (_: Exception) {
            val fallback = execSu("cat $q 2>/dev/null")
            if (fallback.ok) fallback.stdout else null
        }
    }

    fun writeRootFile(remotePath: String, content: String, mode: String = "0644"): ShellResult {
        val parent = remotePath.substringBeforeLast('/', "/data/adb")
        val tmp = "${remotePath}.grtmp"
        val b64 = Base64.encodeToString(content.toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
        val script = buildString {
            appendLine("mkdir -p ${shQuote(parent)}")
            appendLine("printf '%s' ${shQuote(b64)} | base64 -d > ${shQuote(tmp)}")
            appendLine("chmod $mode ${shQuote(tmp)}")
            appendLine("mv ${shQuote(tmp)} ${shQuote(remotePath)}")
        }
        return execSu(script)
    }

    fun detectDeviceRootInfo(): DeviceRootInfo {
        val probe = execSu(
            """
            uid=$(id -u 2>/dev/null)
            mv=$(magisk -v 2>/dev/null || true)
            kv=$(ksud -V 2>/dev/null || ([ -d /data/adb/ksu ] && echo "ksu-detected") || true)
            av=$(apd -V 2>/dev/null || ([ -d /data/adb/ap ] && echo "apatch-detected") || true)
            echo "UID=${'$'}uid"
            echo "MAGISK=${'$'}mv"
            echo "KSU=${'$'}kv"
            echo "APATCH=${'$'}av"
            echo "MODEL=$(getprop ro.product.model)"
            echo "DEVICE=$(getprop ro.product.device)"
            echo "REL=$(getprop ro.build.version.release)"
            echo "SDK=$(getprop ro.build.version.sdk)"
            echo "SE=$(getenforce 2>/dev/null | head -n1 || echo unknown)"
            echo "VBMETA=$(getprop ro.boot.vbmeta.digest)"
            """.trimIndent(),
            timeoutMs = 7000L,
        )

        if (!probe.ok && probe.stdout.isBlank()) {
            return DeviceRootInfo(
                rootGranted = false,
                provider = RootProvider.NONE,
                providerVersion = "Not granted",
                model = android.os.Build.MODEL,
                device = android.os.Build.DEVICE,
                androidRelease = android.os.Build.VERSION.RELEASE,
                sdkInt = android.os.Build.VERSION.SDK_INT,
                selinux = "unknown",
                vbmetaDigest = "",
            )
        }

        val map = mutableMapOf<String, String>()
        probe.stdout.lineSequence().forEach { line ->
            val idx = line.indexOf('=')
            if (idx > 0) map[line.substring(0, idx).trim()] = line.substring(idx + 1).trim()
        }

        val isRoot = map["UID"] == "0"
        val magiskVer = map["MAGISK"].orEmpty()
        val ksuVer = map["KSU"].orEmpty()
        val apatchVer = map["APATCH"].orEmpty()

        val (provider, ver) = when {
            !isRoot -> RootProvider.NONE to "SU Denied"
            magiskVer.isNotEmpty() -> RootProvider.MAGISK to magiskVer
            apatchVer.isNotEmpty() -> RootProvider.APATCH to apatchVer
            ksuVer.isNotEmpty() -> RootProvider.KERNELSU to ksuVer
            else -> RootProvider.UNKNOWN to "su (uid=0)"
        }

        val seLines = map["SE"].orEmpty().lines().lastOrNull { it.isNotBlank() } ?: "unknown"
        return DeviceRootInfo(
            rootGranted = isRoot,
            provider = provider,
            providerVersion = ver,
            model = map["MODEL"].orEmpty().ifBlank { android.os.Build.MODEL },
            device = map["DEVICE"].orEmpty().ifBlank { android.os.Build.DEVICE },
            androidRelease = map["REL"].orEmpty().ifBlank { android.os.Build.VERSION.RELEASE },
            sdkInt = map["SDK"]?.toIntOrNull() ?: android.os.Build.VERSION.SDK_INT,
            selinux = seLines,
            vbmetaDigest = map["VBMETA"].orEmpty(),
        )
    }
}

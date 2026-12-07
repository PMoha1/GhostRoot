package com.pmoha1.ghostroot_app

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

data class RecommendedModuleSpec(
    val key: String,
    val displayName: String,
    val roleAr: String,
    val roleEn: String,
    val repoSlug: String,
    val acceptedIds: Set<String>,
    val preferredAssetSubstrings: List<String>,
    val requiredForStealth: Boolean,
)

object ModuleProvisioner {
    val CATALOG = listOf(
        RecommendedModuleSpec(
            key = "zygisk_assistant",
            displayName = "Zygisk Assistant",
            roleAr = "إخفاء مسارات Zygisk وفصل نقاط تحميل Magisk/Overlay عن التطبيقات",
            roleEn = "Hides Zygisk memory maps & unmounts module mounts per app",
            repoSlug = "snake-4/Zygisk-Assistant",
            acceptedIds = setOf("zygisk_assistant", "zygisk-assistant", "shamiko", "zygisk_shamiko"),
            preferredAssetSubstrings = listOf("release.zip", ".zip"),
            requiredForStealth = true,
        ),
        RecommendedModuleSpec(
            key = "tricky_store",
            displayName = "TrickyStoreOSS",
            roleAr = "تزوير شهادة Keystore العتادية (حالة Bootloader مقفل + STRONG Integrity)",
            roleEn = "Hardware Keystore2 spoofing (Bootloader locked + STRONG Keybox)",
            repoSlug = "beakthoven/TrickyStoreOSS",
            acceptedIds = setOf("tricky_store", "trickystoreoss", "teesimulator"),
            preferredAssetSubstrings = listOf("release.zip", ".zip"),
            requiredForStealth = true,
        ),
        RecommendedModuleSpec(
            key = "playintegrityfix",
            displayName = "PlayIntegrityFork",
            roleAr = "تزوير بصمة الجهاز في فحص Play Integrity مع الحفاظ على Keybox",
            roleEn = "Device build spoofing for Play Integrity while preserving TrickyStore",
            repoSlug = "osm0sis/PlayIntegrityFork",
            acceptedIds = setOf("playintegrityfix", "playintegrityfork"),
            preferredAssetSubstrings = listOf("playintegrityfork", ".zip"),
            requiredForStealth = true,
        ),
        RecommendedModuleSpec(
            key = "rezygisk",
            displayName = "ReZygisk",
            roleAr = "بيئة Zygisk مفتوحة المصدر (مطلوبة لـ KernelSU / APatch أو عند تعطيل Zygisk)",
            roleEn = "Open-source Zygisk runtime (needed for KernelSU / APatch or external Zygisk)",
            repoSlug = "PerformanC/ReZygisk",
            acceptedIds = setOf("rezygisk", "zygisksu", "zygisknext", "neozygisk"),
            preferredAssetSubstrings = listOf("release.zip", ".zip"),
            requiredForStealth = false,
        ),
    )

    fun httpGetString(urlStr: String, timeoutMs: Int = 15000): String {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "GhostRoot-Android/1.0")
            setRequestProperty("Accept", "application/vnd.github+json, text/plain, */*")
        }
        try {
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val body = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code from $urlStr")
            }
            return body
        } finally {
            conn.disconnect()
        }
    }

    fun inspectModules(provider: RootProvider): Map<String, Any> {
        val script = """
            for d in /data/adb/modules/*; do
              [ -d "${'$'}d" ] || continue
              id="${'$'}(basename "${'$'}d")"
              dis=0; [ -f "${'$'}d/disable" ] && dis=1
              rem=0; [ -f "${'$'}d/remove" ] && rem=1
              name=""; ver=""
              if [ -f "${'$'}d/module.prop" ]; then
                name=$(grep -m1 '^name=' "${'$'}d/module.prop" | cut -d= -f2-)
                ver=$(grep -m1 '^version=' "${'$'}d/module.prop" | cut -d= -f2-)
              fi
              echo "MOD|${'$'}id|${'$'}name|${'$'}ver|${'$'}dis|${'$'}rem"
            done
            if command -v magisk >/dev/null 2>&1; then
              z=$(magisk --sqlite "SELECT value FROM settings WHERE key='zygisk';" 2>/dev/null | cut -d= -f2)
              dl=$(magisk --sqlite "SELECT value FROM settings WHERE key='denylist';" 2>/dev/null | cut -d= -f2)
              echo "MAGISK_SETTINGS|zygisk=${'$'}{z:-0}|denylist=${'$'}{dl:-0}"
            fi
        """.trimIndent()

        val res = RootShell.execSu(script)
        val installed = mutableListOf<Map<String, Any>>()
        var magiskZygisk = false
        var magiskDenylist = false

        res.stdout.lineSequence().forEach { line ->
            when {
                line.startsWith("MOD|") -> {
                    val p = line.split("|", limit = 6)
                    if (p.size >= 6) {
                        installed.add(
                            mapOf(
                                "id" to p[1],
                                "name" to p[2].ifBlank { p[1] },
                                "version" to p[3],
                                "disabled" to (p[4] == "1"),
                                "pendingRemove" to (p[5] == "1"),
                            )
                        )
                    }
                }
                line.startsWith("MAGISK_SETTINGS|") -> {
                    magiskZygisk = line.contains("zygisk=1")
                    magiskDenylist = line.contains("denylist=1")
                }
            }
        }

        val activeIds = installed.filter { !(it["disabled"] as Boolean) && !(it["pendingRemove"] as Boolean) }
            .map { (it["id"] as String).lowercase() }
            .toSet()

        val hasAnyZygiskRuntime = magiskZygisk || activeIds.any {
            it in setOf("rezygisk", "zygisksu", "zygisknext", "neozygisk")
        }

        val catalogStates = CATALOG.map { spec ->
            val matched = installed.firstOrNull { mod ->
                val mid = (mod["id"] as String).lowercase()
                mid in spec.acceptedIds || spec.acceptedIds.any { mid.contains(it) }
            }
            val effectiveInstalled = when {
                matched != null -> true
                spec.key == "rezygisk" && magiskZygisk -> true
                else -> false
            }
            val enabled = when {
                matched != null -> !(matched["disabled"] as Boolean) && !(matched["pendingRemove"] as Boolean)
                spec.key == "rezygisk" && magiskZygisk -> true
                else -> false
            }
            val activeVersion = matched?.get("version") as? String
                ?: if (spec.key == "rezygisk" && magiskZygisk) "Magisk Built-in Zygisk" else ""

            mapOf(
                "key" to spec.key,
                "displayName" to spec.displayName,
                "roleAr" to spec.roleAr,
                "roleEn" to spec.roleEn,
                "repoSlug" to spec.repoSlug,
                "installed" to effectiveInstalled,
                "enabled" to enabled,
                "installedId" to (matched?.get("id") ?: if (spec.key == "rezygisk" && magiskZygisk) "magisk-zygisk" else ""),
                "installedName" to (matched?.get("name") ?: ""),
                "version" to activeVersion,
                "requiredForStealth" to (spec.requiredForStealth || (!hasAnyZygiskRuntime && spec.key == "rezygisk")),
            )
        }

        return mapOf(
            "installedModules" to installed,
            "catalog" to catalogStates,
            "magiskZygisk" to magiskZygisk,
            "magiskDenylistEnforced" to magiskDenylist,
            "hasZygiskRuntime" to hasAnyZygiskRuntime,
            "provider" to provider.id,
        )
    }

    fun installCatalogModule(context: Context, moduleKey: String, provider: RootProvider): Map<String, Any> {
        val spec = CATALOG.firstOrNull { it.key == moduleKey }
            ?: throw IllegalArgumentException("Unknown module key: $moduleKey")

        val releaseJson = JSONObject(httpGetString("https://api.github.com/repos/${spec.repoSlug}/releases/latest"))
        val tagName = releaseJson.optString("tag_name", "latest")
        val assets = releaseJson.optJSONArray("assets")
            ?: throw IllegalStateException("No assets published in latest release for ${spec.repoSlug}")

        var chosenUrl = ""
        var chosenName = ""
        for (hint in spec.preferredAssetSubstrings) {
            for (i in 0 until assets.length()) {
                val obj = assets.getJSONObject(i)
                val name = obj.optString("name", "")
                val url = obj.optString("browser_download_url", "")
                if (name.endsWith(".zip", ignoreCase = true) &&
                    !name.contains("debug", ignoreCase = true) &&
                    name.contains(hint, ignoreCase = true)
                ) {
                    chosenUrl = url
                    chosenName = name
                    break
                }
            }
            if (chosenUrl.isNotEmpty()) break
        }
        if (chosenUrl.isEmpty()) {
            throw IllegalStateException("Could not find suitable release .zip asset for ${spec.repoSlug}")
        }

        val localZip = File(context.cacheDir, "gr_${spec.key}.zip")
        val conn = (URL(chosenUrl).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 20000
            readTimeout = 45000
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "GhostRoot-Android/1.0")
        }
        try {
            if (conn.responseCode !in 200..299) {
                throw IllegalStateException("Download failed: HTTP ${conn.responseCode}")
            }
            conn.inputStream.use { input ->
                localZip.outputStream().use { out -> input.copyTo(out) }
            }
        } finally {
            conn.disconnect()
        }

        val bytes = localZip.readBytes()
        require(bytes.size > 4096 && bytes[0] == 0x50.toByte() && bytes[1] == 0x4B.toByte()) {
            "Downloaded file is not a valid module ZIP archive ($chosenName)"
        }

        val remoteZip = "/data/local/tmp/ghostroot_install_${spec.key}.zip"
        val installCmd = when (provider) {
            RootProvider.MAGISK -> "magisk --install-module ${RootShell.shQuote(remoteZip)}"
            RootProvider.KERNELSU -> "ksud module install ${RootShell.shQuote(remoteZip)}"
            RootProvider.APATCH -> "apd module install ${RootShell.shQuote(remoteZip)}"
            else -> """
                if command -v magisk >/dev/null 2>&1; then
                  magisk --install-module ${RootShell.shQuote(remoteZip)}
                elif command -v ksud >/dev/null 2>&1; then
                  ksud module install ${RootShell.shQuote(remoteZip)}
                elif command -v apd >/dev/null 2>&1; then
                  apd module install ${RootShell.shQuote(remoteZip)}
                else
                  echo "No module installer binary found" >&2
                  exit 1
                fi
            """.trimIndent()
        }

        val res = RootShell.execSu(
            """
            cp ${RootShell.shQuote(localZip.absolutePath)} ${RootShell.shQuote(remoteZip)}
            chmod 0644 ${RootShell.shQuote(remoteZip)}
            $installCmd
            rc=${'$'}?
            rm -f ${RootShell.shQuote(remoteZip)}
            exit ${'$'}rc
            """.trimIndent(),
            timeoutMs = 60000L,
        )
        localZip.delete()

        return mapOf(
            "success" to res.ok,
            "moduleKey" to spec.key,
            "version" to tagName,
            "asset" to chosenName,
            "rebootRequired" to res.ok,
            "log" to (res.stdout + "\n" + res.stderr).trim(),
        )
    }

    fun setMagiskZygisk(enabled: Boolean): ShellResult {
        val v = if (enabled) 1 else 0
        return RootShell.execSu(
            "magisk --sqlite \"INSERT OR REPLACE INTO settings (key, value) VALUES ('zygisk', $v);\""
        )
    }
}

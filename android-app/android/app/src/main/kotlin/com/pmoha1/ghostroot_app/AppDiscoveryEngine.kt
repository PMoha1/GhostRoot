package com.pmoha1.ghostroot_app

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.Drawable
import android.os.Build
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.util.zip.ZipFile

object AppDiscoveryEngine {
    val KNOWN_ROOT_UTILITIES: Map<String, String> = mapOf(
        "com.termux" to "Terminal emulator & Linux shell",
        "com.termux.api" to "Termux:API hardware bridge",
        "com.termux.boot" to "Termux:Boot startup runner",
        "com.termux.tasker" to "Termux:Tasker plugin",
        "com.topjohnwu.magisk" to "Magisk Manager",
        "io.github.huskydg.magisk" to "Kitsune Mask / Magisk Delta",
        "io.github.vvb2060.magisk" to "Magisk Alpha",
        "me.weishu.kernelsu" to "KernelSU Manager",
        "me.bmax.apatch" to "APatch Manager",
        "org.lsposed.manager" to "LSPosed Manager",
        "io.github.lsposed.manager" to "LSPosed Manager",
        "com.dergoogler.mmrl" to "MMRL Module Manager",
        "com.dergoogler.mmrl.wx" to "WebUI X Manager",
        "bin.mt.plus" to "MT Manager (Root file editor)",
        "bin.mt.plus.canary" to "MT Manager Canary",
        "com.ace.ex.file.manager" to "Root-capable File Manager",
        "pl.solidexplorer2" to "Solid Explorer",
        "com.mixplorer" to "MiXplorer",
        "com.mixplorer.silver" to "MiXplorer Silver",
        "com.speedsoftware.rootexplorer" to "Root Explorer",
        "moe.shizuku.privileged.api" to "Shizuku Server",
        "dev.ukanth.ufirewall" to "AFWall+ Root Firewall",
        "org.swiftbackup" to "Swift Backup",
        "eu.thedarken.sdmse" to "SD Maid SE",
        "com.franco.kernel" to "Franco Kernel Manager",
        "flar2.exkernelmanager" to "EX Kernel Manager",
        "com.smartpack.kernelmanager" to "SmartPack Kernel Manager",
    )

    val STRICT_PROTECTED_HINTS: Set<String> = setOf(
        "com.whatsapp",
        "com.whatsapp.w4b",
        "com.ahd.jaib",
        "com.ama.wecashmobileapp",
        "com.binance.dev",
        "com.binance.us",
        "sohailmobily.s2d.com",
        "gr.nikolasspyr.integritycheck",
        "com.henrikherzig.playintegritychecker",
        "io.github.vvb2060.keyattestation",
        "com.google.android.apps.walletnfcrel",
        "com.google.android.apps.nbu.paisa.user",
        "com.azure.authenticator",
    )

    private val MANIFEST_MARKERS = listOf(
        "ACCESS_SUPERUSER",
        "xposedmodule",
        "shizuku",
    )

    private val DEX_MARKERS = listOf(
        "Lcom/topjohnwu/superuser/",
        "Leu/chainfire/libsuperuser/",
        "Lcom/stericson/RootTools/",
        "Lcom/stericson/RootShell/",
        "Lcom/scottyab/rootbeer/",
    )

    fun scanInstalledApps(
        context: Context,
        provider: RootProvider,
        allowlist: Set<String>,
        suGrantedUids: Set<Int>,
        suGrantedPackages: Set<String>,
        denyListPackages: Set<String>,
        trickyTargets: Map<String, String>,
        apatchExcludeMap: Map<String, Pair<Boolean, Boolean>>,
        deepDex: Boolean = false,
        hiddenMagiskPkg: String? = null,
    ): List<Map<String, Any>> {
        val pm = context.packageManager
        val selfPkg = context.packageName
        val iconsDir = File(context.cacheDir, "icons").apply { mkdirs() }
        val installed = getInstalledThirdPartyApps(pm)

        val results = mutableListOf<Map<String, Any>>()
        for (pkgInfo in installed) {
            val appInfo = pkgInfo.applicationInfo ?: continue
            val pkg = pkgInfo.packageName
            if (pkg == selfPkg || pkg == hiddenMagiskPkg) continue

            val label = pm.getApplicationLabel(appInfo)?.toString()?.ifBlank { pkg } ?: pkg
            val iconPath = ensureCachedIcon(pm, appInfo, pkgInfo.lastUpdateTime, iconsDir)
            val uid = appInfo.uid
            val isAllowed = pkg in allowlist

            val hasSuPolicy = when (provider) {
                RootProvider.APATCH -> apatchExcludeMap[pkg]?.second == true || pkg in suGrantedPackages
                else -> (uid in suGrantedUids) || (pkg in suGrantedPackages)
            }
            val inDenyList = when (provider) {
                RootProvider.APATCH -> apatchExcludeMap[pkg]?.first == true
                RootProvider.MAGISK -> pkg in denyListPackages
                else -> pkg in trickyTargets
            }

            val apkSignals = inspectApkSignals(
                apkPath = appInfo.sourceDir,
                pkg = pkg,
                deepDex = deepDex && pkg !in STRICT_PROTECTED_HINTS && pkg !in KNOWN_ROOT_UTILITIES,
            )

            val manifestHits = apkSignals.first
            val dexHits = apkSignals.second
            val hasAntiRoot = dexHits.any { it.contains("rootbeer") } || pkg in STRICT_PROTECTED_HINTS
            val hasExecDex = dexHits.any {
                it.contains("topjohnwu/superuser") ||
                    it.contains("libsuperuser") ||
                    it.contains("RootTools") ||
                    it.contains("RootShell")
            }
            val knownDesc = KNOWN_ROOT_UTILITIES[pkg]

            val category: String
            val reasons = mutableListOf<String>()

            if (isAllowed || hasSuPolicy) {
                category = "allowlisted"
                if (knownDesc != null) reasons.add(knownDesc)
                if (isAllowed) reasons.add("In GhostRoot allowlist")
                if (hasSuPolicy) reasons.add("Active SU permission")
            } else if ("xposedmodule" in manifestHits) {
                category = "xposed"
                reasons.add("Xposed / LSPosed module metadata")
            } else if (!hasAntiRoot && ("ACCESS_SUPERUSER" in manifestHits || hasExecDex || knownDesc != null)) {
                category = "root_candidate"
                if ("ACCESS_SUPERUSER" in manifestHits) reasons.add("Manifest: ACCESS_SUPERUSER")
                if (hasExecDex) reasons.add("DEX: root execution framework")
                if (knownDesc != null) reasons.add("Known root utility: $knownDesc")
            } else if ("shizuku" in manifestHits && pkg != "moe.shizuku.privileged.api") {
                category = "shizuku"
                reasons.add("Shizuku Binder client (does not need direct su)")
            } else {
                category = "stealth"
                if (hasAntiRoot) reasons.add("Protected / Anti-Root sensitive target")
                if (trickyTargets.containsKey(pkg)) reasons.add("TrickyStore (${trickyTargets[pkg].let { if (it == "!") "Generate !" else "Auto" }})")
            }

            results.add(
                mapOf(
                    "packageName" to pkg,
                    "label" to label,
                    "uid" to uid,
                    "versionName" to (pkgInfo.versionName ?: ""),
                    "iconPath" to (iconPath ?: ""),
                    "category" to category,
                    "allowlisted" to isAllowed,
                    "suGranted" to hasSuPolicy,
                    "isolated" to inDenyList,
                    "trickyMode" to (trickyTargets[pkg] ?: "NONE"),
                    "reasons" to reasons,
                )
            )
        }

        val order = mapOf("root_candidate" to 0, "allowlisted" to 1, "shizuku" to 2, "xposed" to 3, "stealth" to 4)
        results.sortWith(compareBy({ order[it["category"]] ?: 9 }, { (it["label"] as String).lowercase() }))
        return results
    }

    fun inspectSingleApkManifest(apkPath: String?): Set<String> {
        if (apkPath.isNullOrBlank()) return emptySet()
        return inspectApkSignals(apkPath, "", deepDex = false).first
    }

    private fun inspectApkSignals(
        apkPath: String?,
        pkg: String,
        deepDex: Boolean,
    ): Pair<Set<String>, Set<String>> {
        if (apkPath.isNullOrBlank()) return emptySet<String>() to emptySet()
        val mfHits = mutableSetOf<String>()
        val dexHits = mutableSetOf<String>()
        try {
            ZipFile(File(apkPath)).use { zip ->
                zip.getEntry("AndroidManifest.xml")?.let { entry ->
                    zip.getInputStream(entry).use { stream ->
                        mfHits.addAll(scanStreamMarkers(stream, MANIFEST_MARKERS, stripNulls = true, maxBytes = 2_000_000L))
                    }
                }
                if (deepDex && !pkg.startsWith("org.chromium.webapk.")) {
                    for (dexName in listOf("classes.dex", "classes2.dex")) {
                        val entry = zip.getEntry(dexName) ?: continue
                        zip.getInputStream(entry).use { stream ->
                            dexHits.addAll(scanStreamMarkers(stream, DEX_MARKERS, stripNulls = false, maxBytes = 18_000_000L))
                        }
                    }
                }
            }
        } catch (_: Exception) {
            // Unreadable split/protected APK skipped cleanly
        }
        return mfHits to dexHits
    }

    private fun scanStreamMarkers(
        input: InputStream,
        markers: List<String>,
        stripNulls: Boolean,
        maxBytes: Long,
    ): Set<String> {
        val found = mutableSetOf<String>()
        val targetBytes = markers.map { it to it.toByteArray(Charsets.US_ASCII) }
        val maxPatternLen = targetBytes.maxOfOrNull { it.second.size } ?: 0
        val buf = ByteArray(16384)
        var tail = ByteArray(0)
        var totalRead = 0L

        while (totalRead < maxBytes && found.size < markers.size) {
            val n = input.read(buf)
            if (n <= 0) break
            totalRead += n

            val chunk = if (stripNulls) {
                val filtered = ByteArray(n)
                var count = 0
                for (i in 0 until n) {
                    if (buf[i] != 0.toByte()) filtered[count++] = buf[i]
                }
                filtered.copyOf(count)
            } else {
                buf.copyOf(n)
            }

            if (chunk.isEmpty()) continue
            val window = ByteArray(tail.size + chunk.size)
            System.arraycopy(tail, 0, window, 0, tail.size)
            System.arraycopy(chunk, 0, window, tail.size, chunk.size)

            for ((label, pattern) in targetBytes) {
                if (label !in found && indexOfBytes(window, pattern) >= 0) {
                    found.add(label)
                }
            }
            val keep = minOf(maxPatternLen, window.size)
            tail = window.copyOfRange(window.size - keep, window.size)
        }
        return found
    }

    private fun indexOfBytes(haystack: ByteArray, needle: ByteArray): Int {
        if (needle.isEmpty() || haystack.size < needle.size) return -1
        val first = needle[0]
        val maxStart = haystack.size - needle.size
        var i = 0
        while (i <= maxStart) {
            if (haystack[i] != first) {
                i++
                continue
            }
            var j = 1
            while (j < needle.size && haystack[i + j] == needle[j]) j++
            if (j == needle.size) return i
            i++
        }
        return -1
    }

    private fun getInstalledThirdPartyApps(pm: PackageManager): List<PackageInfo> {
        val all = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(0)
        }
        return all.filter { info ->
            val flags = info.applicationInfo?.flags ?: 0
            (flags and ApplicationInfo.FLAG_SYSTEM) == 0 &&
                (flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
        }
    }

    private fun ensureCachedIcon(
        pm: PackageManager,
        appInfo: ApplicationInfo,
        lastUpdateTime: Long,
        iconsDir: File,
    ): String? {
        val outFile = File(iconsDir, "${appInfo.packageName}.png")
        if (outFile.exists() && outFile.lastModified() >= lastUpdateTime) {
            return outFile.absolutePath
        }
        return try {
            val drawable: Drawable = pm.getApplicationIcon(appInfo)
            val bmp = Bitmap.createBitmap(72, 72, Bitmap.Config.ARGB_8888)
            val canvas = Canvas(bmp)
            drawable.setBounds(0, 0, canvas.width, canvas.height)
            drawable.draw(canvas)
            FileOutputStream(outFile).use { fos ->
                bmp.compress(Bitmap.CompressFormat.PNG, 90, fos)
            }
            bmp.recycle()
            outFile.absolutePath
        } catch (_: Exception) {
            null
        }
    }
}

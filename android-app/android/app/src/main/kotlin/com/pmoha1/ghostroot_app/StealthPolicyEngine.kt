package com.pmoha1.ghostroot_app

import android.content.Context
import org.json.JSONObject
import org.xmlpull.v1.XmlPullParser
import org.xmlpull.v1.XmlPullParserFactory
import java.io.ByteArrayInputStream
import java.io.StringReader
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

object StealthPolicyEngine {
    const val ALLOWLIST_PATH = "/data/adb/ghostroot/allowlist.txt"
    const val GUARD_SCRIPT_PATH = "/data/adb/service.d/ghostroot_guard.sh"
    const val TRICKY_TARGET_PATH = "/data/adb/tricky_store/target.txt"
    const val APATCH_PKG_CONFIG = "/data/adb/ap/package_config"
    private const val KEYBOX_PATH = "/data/adb/tricky_store/keybox.xml"
    private const val CRL_URL = "https://android.googleapis.com/attestation/status"
    private const val DAIFUKU_RAW = "https://raw.githubusercontent.com/ericinacio/OTA-PIF-Miner/main/betas/daifuku"
    private const val CANARY_RAW = "https://raw.githubusercontent.com/ericinacio/OTA-PIF-Miner/main/canary"

    private val DEFAULT_ALLOWLIST = setOf("com.termux")

    private val PLAY_DENYLIST_PAIRS = listOf(
        "com.google.android.gms" to "com.google.android.gms",
        "com.google.android.gms" to "com.google.android.gms.unstable",
        "com.google.android.gms" to "com.google.android.gms.persistent",
        "com.google.android.gms" to "com.google.android.gms.ui",
        "com.google.android.gms" to "com.google.android.gms:snet",
        "com.google.android.gsf" to "com.google.android.gsf",
        "com.android.vending" to "com.android.vending",
        "com.android.vending" to "com.android.vending:background",
    )

    private val DEFAULT_FORCED_TARGETS = listOf(
        "com.android.vending",
        "com.google.android.gsf",
        "com.google.android.gms",
        "com.google.android.ims",
        "gr.nikolasspyr.integritycheck",
        "com.henrikherzig.playintegritychecker",
        "io.github.vvb2060.keyattestation",
        "icu.nullptr.nativetest",
        "com.reveny.nativecheck",
        "com.zhenxi.hunter",
        "io.liankong.riskdetector",
        "luna.safe.luna",
        "com.whatsapp",
        "com.whatsapp.w4b",
    )

    private val LEAK_MAP_RE = Regex("(magisk|zygisk|lsposed|xposed|shamiko|tricky|bootloaderspoofer|riru)", RegexOption.IGNORE_CASE)
    private val LEAK_MOUNT_RE = Regex("(magisk|/data/adb|/debug_ramdisk|lsposed|KSU|APatch)", RegexOption.IGNORE_CASE)

    fun loadAllowlist(): Set<String> {
        val raw = RootShell.readRootFile(ALLOWLIST_PATH) ?: return DEFAULT_ALLOWLIST
        val parsed = raw.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .mapNotNull { runCatching { RootShell.validateIdentifier(it) }.getOrNull() }
            .toSet()
        return parsed.ifEmpty { DEFAULT_ALLOWLIST }
    }

    fun saveAllowlist(allowlist: Set<String>) {
        val valid = allowlist.map { RootShell.validateIdentifier(it) }.sorted()
        val content = buildString {
            appendLine("# GhostRoot persistent allowlist (apps allowed to see & use root)")
            valid.forEach { appendLine(it) }
        }
        RootShell.writeRootFile(ALLOWLIST_PATH, content, "0644")
    }

    fun detectHiddenMagiskPackage(): String? {
        val res = RootShell.execSu(
            """
            req=$(magisk --sqlite "SELECT value FROM strings WHERE key='requester';" 2>/dev/null | cut -d= -f2)
            echo "${'$'}req"
            """.trimIndent()
        )
        val cand = res.stdout.trim()
        return if (cand.isNotEmpty() && cand != "com.topjohnwu.magisk") {
            runCatching { RootShell.validateIdentifier(cand) }.getOrNull()
        } else {
            null
        }
    }

    fun getMagiskState(): Triple<Set<Int>, Set<String>, Set<String>> {
        val res = RootShell.execSu(
            """
            magisk --sqlite "SELECT uid || '|' || policy FROM policies WHERE policy=2;" 2>/dev/null
            echo "---DL---"
            magisk --denylist ls 2>/dev/null
            """.trimIndent()
        )
        val uids = mutableSetOf<Int>()
        val dlPackages = mutableSetOf<String>()
        var inDl = false
        res.stdout.lineSequence().forEach { line ->
            val trimmed = line.trim()
            if (trimmed == "---DL---") {
                inDl = true
                return@forEach
            }
            if (!inDl) {
                val uid = trimmed.substringBefore('|').toIntOrNull()
                if (uid != null) uids.add(uid)
            } else if (trimmed.contains('|')) {
                dlPackages.add(trimmed.substringBefore('|'))
            }
        }
        return Triple(uids, dlPackages, emptySet())
    }

    fun getKernelSuAllowlistPackages(): Set<String> {
        val raw = RootShell.readRootFile("/data/adb/ksu/.allowlist") ?: return emptySet()
        return raw.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .toSet()
    }

    fun getApatchPackageConfig(): Map<String, Pair<Boolean, Boolean>> {
        val raw = RootShell.readRootFile(APATCH_PKG_CONFIG) ?: return emptyMap()
        val map = mutableMapOf<String, Pair<Boolean, Boolean>>()
        raw.lineSequence().drop(1).forEach { line ->
            val p = line.trim().split(',')
            if (p.size >= 3 && p[0].isNotBlank()) {
                map[p[0]] = (p[1] == "1") to (p[2] == "1")
            }
        }
        return map
    }

    fun parseTrickyTargets(): Map<String, String> {
        val raw = RootShell.readRootFile(TRICKY_TARGET_PATH) ?: return emptyMap()
        val result = linkedMapOf<String, String>()
        raw.lineSequence().forEach { rawLine ->
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) return@forEach
            when {
                line.endsWith("!") || line.endsWith("?") -> {
                    val pkg = line.dropLast(1)
                    if (pkg.isNotEmpty()) result[pkg] = line.last().toString()
                }
                else -> result[line] = ""
            }
        }
        return result
    }

    fun buildDashboardSnapshot(context: Context, deepDex: Boolean = false): Map<String, Any> {
        val dev = RootShell.detectDeviceRootInfo()
        if (!dev.rootGranted) {
            return mapOf(
                "rootGranted" to false,
                "provider" to dev.provider.id,
                "providerDisplay" to dev.provider.displayName,
                "providerVersion" to dev.providerVersion,
                "model" to dev.model,
                "device" to dev.device,
                "androidRelease" to dev.androidRelease,
                "sdkInt" to dev.sdkInt,
                "selinux" to dev.selinux,
                "bootHashSynced" to false,
                "guardEnabled" to false,
                "apps" to emptyList<Any>(),
                "allowlist" to emptyList<String>(),
                "modules" to emptyMap<String, Any>(),
                "keybox" to emptyMap<String, Any>(),
                "pif" to emptyMap<String, Any>(),
            )
        }

        val modules = ModuleProvisioner.inspectModules(dev.provider)
        val allowlist = loadAllowlist()
        val hiddenMagisk = if (dev.provider == RootProvider.MAGISK) detectHiddenMagiskPackage() else null
        val (suUids, denyPkgs, _) = if (dev.provider == RootProvider.MAGISK) getMagiskState() else Triple(emptySet(), emptySet(), emptySet())
        val apatchCfg = if (dev.provider == RootProvider.APATCH) getApatchPackageConfig() else emptyMap()
        val ksuPkgs = if (dev.provider == RootProvider.KERNELSU) getKernelSuAllowlistPackages() else emptySet()
        val trickyTargets = parseTrickyTargets()

        val apps = AppDiscoveryEngine.scanInstalledApps(
            context = context,
            provider = dev.provider,
            allowlist = allowlist,
            suGrantedUids = suUids,
            suGrantedPackages = ksuPkgs,
            denyListPackages = denyPkgs,
            trickyTargets = trickyTargets,
            apatchExcludeMap = apatchCfg,
            deepDex = deepDex,
            hiddenMagiskPkg = hiddenMagisk,
        )

        val bootHash = (RootShell.readRootFile("/data/adb/boot_hash") ?: "").trim().lowercase()
        val bootHashSynced = dev.vbmetaDigest.length == 64 && bootHash == dev.vbmetaDigest.lowercase()
        val guardEnabled = RootShell.execSu("[ -x ${RootShell.shQuote(GUARD_SCRIPT_PATH)} ]").ok

        return mapOf(
            "rootGranted" to true,
            "provider" to dev.provider.id,
            "providerDisplay" to dev.provider.displayName,
            "providerVersion" to dev.providerVersion,
            "model" to dev.model,
            "device" to dev.device,
            "androidRelease" to dev.androidRelease,
            "sdkInt" to dev.sdkInt,
            "selinux" to dev.selinux,
            "bootHashSynced" to bootHashSynced,
            "guardEnabled" to guardEnabled,
            "allowlist" to allowlist.sorted(),
            "apps" to apps,
            "modules" to modules,
            "keybox" to inspectKeybox(checkCrl = false),
            "pif" to inspectActivePif(dev.sdkInt),
        )
    }

    fun applyGlobalStealth(
        context: Context,
        customAllowlist: Set<String>? = null,
        pruneSuPolicies: Boolean = true,
    ): Map<String, Any> {
        val dev = RootShell.detectDeviceRootInfo()
        require(dev.rootGranted) { "Root permission (su) is required" }

        val allow = (customAllowlist ?: loadAllowlist()).map { RootShell.validateIdentifier(it) }.toMutableSet()
        if (allow.isEmpty()) allow.add("com.termux")
        saveAllowlist(allow)

        val effectiveAllow = allow.toMutableSet()
        val hiddenMagisk = if (dev.provider == RootProvider.MAGISK) detectHiddenMagiskPackage() else null
        if (hiddenMagisk != null) effectiveAllow.add(hiddenMagisk)
        effectiveAllow.add(context.packageName)

        val allUserPkgsAndUids = getThirdPartyPackageUids()
        val userPkgs = allUserPkgsAndUids.keys.sorted()

        when (dev.provider) {
            RootProvider.MAGISK -> syncMagiskStealth(effectiveAllow, allUserPkgsAndUids, pruneSuPolicies)
            RootProvider.APATCH -> syncApatchStealth(effectiveAllow, allUserPkgsAndUids)
            else -> Unit
        }

        val targetCount = syncTrickyStoreAndBootHash(effectiveAllow, userPkgs, dev.vbmetaDigest)
        val guardRes = enableBootGuard()

        return mapOf(
            "success" to true,
            "provider" to dev.provider.id,
            "allowlist" to allow.sorted(),
            "isolatedCount" to userPkgs.count { it !in effectiveAllow },
            "trickyTargetsCount" to targetCount,
            "bootGuardEnabled" to guardRes,
        )
    }

    fun setPackageRootAccess(
        context: Context,
        packageName: String,
        allowRoot: Boolean,
        forceStop: Boolean = true,
    ): Map<String, Any> {
        val pkg = RootShell.validateIdentifier(packageName)
        val dev = RootShell.detectDeviceRootInfo()
        require(dev.rootGranted) { "Root permission (su) is required" }

        val allow = loadAllowlist().toMutableSet()
        if (allowRoot) {
            allow.add(pkg)
        } else {
            allow.remove(pkg)
        }
        saveAllowlist(allow)

        val uid = getPackageUid(pkg)
        val syncSummary = applyGlobalStealth(context, allow, pruneSuPolicies = false)

        when (dev.provider) {
            RootProvider.MAGISK -> {
                if (uid != null) {
                    if (allowRoot) {
                        RootShell.execSu(
                            "magisk --sqlite \"INSERT OR REPLACE INTO policies (uid, policy, until, logging, notification) " +
                                "VALUES ($uid, 2, 0, 1, 1);\""
                        )
                    } else {
                        RootShell.execSu("magisk --sqlite \"DELETE FROM policies WHERE uid=$uid;\"")
                    }
                }
            }
            RootProvider.APATCH -> {
                // Updated already inside syncApatchStealth via applyGlobalStealth
            }
            RootProvider.KERNELSU -> {
                // KernelSU grants are managed natively inside KSU Manager kernel supercall profile
            }
            else -> Unit
        }

        if (forceStop) {
            RootShell.execSu("am force-stop ${RootShell.shQuote(pkg)} 2>/dev/null || true")
        }

        return mapOf(
            "success" to true,
            "packageName" to pkg,
            "allowRoot" to allowRoot,
            "uid" to (uid ?: -1),
            "provider" to dev.provider.id,
            "requiresKsuManagerProfile" to (dev.provider == RootProvider.KERNELSU && allowRoot),
            "isolatedCount" to (syncSummary["isolatedCount"] ?: 0),
        )
    }

    private fun syncMagiskStealth(
        effectiveAllow: Set<String>,
        pkgUids: Map<String, Int>,
        pruneSuPolicies: Boolean,
    ) {
        val existingDl = RootShell.execSu("magisk --denylist ls 2>/dev/null")
            .stdout.lineSequence().map { it.trim() }.filter { it.contains('|') }.toSet()

        val cmds = StringBuilder()
        cmds.appendLine("magisk --denylist disable >/dev/null 2>&1 || magisk --sqlite \"REPLACE INTO settings (key,value) VALUES ('denylist',0);\"")

        for ((pkg, proc) in PLAY_DENYLIST_PAIRS) {
            if ("$pkg|$proc" !in existingDl) {
                cmds.appendLine("magisk --denylist add ${RootShell.shQuote(pkg)} ${RootShell.shQuote(proc)} 2>/dev/null || true")
            }
        }
        for (pkg in pkgUids.keys) {
            if (pkg in effectiveAllow) continue
            if ("$pkg|$pkg" !in existingDl) {
                cmds.appendLine("magisk --denylist add ${RootShell.shQuote(pkg)} ${RootShell.shQuote(pkg)} 2>/dev/null || true")
            }
        }
        for (pkg in effectiveAllow) {
            cmds.appendLine("magisk --denylist rm ${RootShell.shQuote(pkg)} 2>/dev/null || true")
            val uid = pkgUids[pkg]
            if (uid != null && pkg != "com.topjohnwu.magisk") {
                cmds.appendLine(
                    "magisk --sqlite \"INSERT OR REPLACE INTO policies (uid, policy, until, logging, notification) VALUES ($uid, 2, 0, 1, 1);\""
                )
            }
        }

        if (pruneSuPolicies) {
            val allowedUids = mutableSetOf(0, 2000)
            effectiveAllow.mapNotNull { pkgUids[it] }.forEach { allowedUids.add(it) }
            val currentPolicies = RootShell.execSu("magisk --sqlite \"SELECT uid FROM policies;\" 2>/dev/null")
            currentPolicies.stdout.lineSequence().forEach { line ->
                val uid = line.substringAfter("uid=", "").trim().toIntOrNull()
                if (uid != null && uid !in allowedUids) {
                    cmds.appendLine("magisk --sqlite \"DELETE FROM policies WHERE uid=$uid;\"")
                }
            }
        }
        RootShell.execSu(cmds.toString(), timeoutMs = 25000L)
    }

    private fun syncApatchStealth(
        effectiveAllow: Set<String>,
        pkgUids: Map<String, Int>,
    ) {
        val sb = StringBuilder("pkg,exclude,allow,uid,to_uid,sctx\n")
        for ((pkg, uid) in pkgUids.toSortedMap()) {
            val isAllowed = pkg in effectiveAllow
            if (isAllowed) {
                sb.appendLine("$pkg,0,1,$uid,0,u:r:magisk:s0")
            } else {
                sb.appendLine("$pkg,1,0,$uid,0,u:r:magisk:s0")
            }
        }
        RootShell.writeRootFile(APATCH_PKG_CONFIG, sb.toString(), "0644")
    }

    private fun syncTrickyStoreAndBootHash(
        effectiveAllow: Set<String>,
        userPkgs: List<String>,
        vbmetaDigest: String,
    ): Int {
        val hasTrickyDir = RootShell.execSu("[ -d /data/adb/tricky_store ]").ok
        if (Regex("[0-9a-fA-F]{64}").matches(vbmetaDigest.trim())) {
            RootShell.writeRootFile("/data/adb/boot_hash", vbmetaDigest.trim().lowercase() + "\n", "0644")
        }
        if (!hasTrickyDir) return 0

        val installedSet = userPkgs.toSet()
        val seen = mutableSetOf<String>()
        val lines = mutableListOf<String>()

        for (pkg in DEFAULT_FORCED_TARGETS) {
            if (pkg !in effectiveAllow && (pkg.startsWith("com.android.") || pkg.startsWith("com.google.android.") || pkg in installedSet)) {
                lines.add("$pkg!")
                seen.add(pkg)
            }
        }
        for (pkg in AppDiscoveryEngine.STRICT_PROTECTED_HINTS.sorted()) {
            if (pkg !in effectiveAllow && pkg !in seen && pkg in installedSet) {
                lines.add("$pkg!")
                seen.add(pkg)
            }
        }
        for (pkg in userPkgs) {
            if (pkg !in effectiveAllow && pkg !in seen) {
                lines.add(pkg)
                seen.add(pkg)
            }
        }

        RootShell.writeRootFile(TRICKY_TARGET_PATH, lines.joinToString("\n") + "\n", "0644")
        return lines.size
    }

    fun enableBootGuard(): Boolean {
        val guardScript = """
            #!/system/bin/sh
            # GhostRoot Universal Zero-Trust Boot Guard (/data/adb/service.d/ghostroot_guard.sh)
            ALLOWLIST="/data/adb/ghostroot/allowlist.txt"
            TARGET="/data/adb/tricky_store/target.txt"
            APCFG="/data/adb/ap/package_config"

            until [ "${'$'}(getprop sys.boot_completed)" = "1" ]; do
                sleep 2
            done
            sleep 3

            mkdir -p /data/adb/ghostroot
            [ -f "${'$'}ALLOWLIST" ] || printf "com.termux\n" > "${'$'}ALLOWLIST"

            if command -v magisk >/dev/null 2>&1; then
                if magisk --denylist status >/dev/null 2>&1; then
                    magisk --denylist disable >/dev/null 2>&1 || true
                fi
                HAVE_DL=${'$'}(magisk --denylist ls 2>/dev/null)
            fi

            ALLOW_SET=${'$'}(grep -vE '^\s*(#|$)' "${'$'}ALLOWLIST" | tr '\r\n' ' ')
            is_allowed() {
                case " ${'$'}ALLOW_SET " in
                    *" ${'$'}1 "*) return 0 ;;
                    *) return 1 ;;
                esac
            }

            HAVE_TS=""
            [ -f "${'$'}TARGET" ] && HAVE_TS=${'$'}(cat "${'$'}TARGET")

            for pkg in ${'$'}(pm list packages -3 2>/dev/null | sed 's/^package://'); do
                if is_allowed "${'$'}pkg"; then
                    continue
                fi
                if command -v magisk >/dev/null 2>&1; then
                    case "${'$'}HAVE_DL" in
                        *"${'$'}pkg|${'$'}pkg"*) : ;;
                        *) magisk --denylist add "${'$'}pkg" "${'$'}pkg" >/dev/null 2>&1 || true ;;
                    esac
                fi
                if [ -d /data/adb/tricky_store ]; then
                    if ! printf '%s\n' "${'$'}HAVE_TS" | grep -qxE "${'$'}{pkg}[!?]?"; then
                        echo "${'$'}pkg" >> "${'$'}TARGET"
                    fi
                fi
            done
        """.trimIndent() + "\n"
        return RootShell.writeRootFile(GUARD_SCRIPT_PATH, guardScript, "0755").ok
    }

    fun disableBootGuard(): Boolean =
        RootShell.execSu("rm -f ${RootShell.shQuote(GUARD_SCRIPT_PATH)}").ok

    fun inspectKeybox(checkCrl: Boolean = true): Map<String, Any> {
        val xmlText = RootShell.readRootFile(KEYBOX_PATH)
        if (xmlText.isNullOrBlank()) {
            return mapOf(
                "present" to false,
                "valid" to false,
                "error" to "Keybox file missing ($KEYBOX_PATH)",
            )
        }

        val crlEntries: JSONObject? = if (checkCrl) {
            runCatching { JSONObject(ModuleProvisioner.httpGetString(CRL_URL, 10000)).optJSONObject("entries") }.getOrNull()
        } else null

        val pemBlocks = mutableListOf<String>()
        val algs = mutableListOf<String>()
        runCatching {
            val factory = XmlPullParserFactory.newInstance()
            val parser = factory.newPullParser()
            parser.setInput(StringReader(xmlText))
            var event = parser.eventType
            while (event != XmlPullParser.END_DOCUMENT) {
                if (event == XmlPullParser.START_TAG) {
                    when (parser.name) {
                        "Key" -> parser.getAttributeValue(null, "algorithm")?.let { algs.add(it) }
                        "Certificate" -> {
                            val text = parser.nextText().trim()
                            if (text.contains("BEGIN CERTIFICATE")) pemBlocks.add(text)
                        }
                    }
                }
                event = parser.next()
            }
        }

        if (pemBlocks.isEmpty()) {
            return mapOf("present" to true, "valid" to false, "error" to "No X.509 certificates parsed in keybox.xml")
        }

        val cf = CertificateFactory.getInstance("X.509")
        val now = Date()
        var minHoursLeft = Double.MAX_VALUE
        var expired = false
        var revoked = false
        var leafSerial = ""

        pemBlocks.forEachIndexed { idx, pem ->
            val cert = cf.generateCertificate(ByteArrayInputStream(pem.toByteArray())) as X509Certificate
            val serial = cert.serialNumber.toString(16).lowercase().trimStart('0').ifEmpty { "0" }
            if (idx == 0) leafSerial = serial
            if (now.after(cert.notAfter) || now.before(cert.notBefore)) expired = true
            val hrs = (cert.notAfter.time - now.time) / 3600000.0
            if (hrs < minHoursLeft) minHoursLeft = hrs
            if (crlEntries != null && (crlEntries.has(serial) || crlEntries.has("0$serial"))) {
                revoked = true
            }
        }

        return mapOf(
            "present" to true,
            "valid" to (!expired && !revoked),
            "algorithms" to algs.distinct(),
            "certCount" to pemBlocks.size,
            "leafSerial" to leafSerial,
            "expired" to expired,
            "revoked" to revoked,
            "crlChecked" to (crlEntries != null),
            "minHoursLeft" to ((minHoursLeft * 10.0).toInt() / 10.0),
        )
    }

    fun inspectActivePif(deviceSdk: Int): Map<String, Any> {
        val raw = RootShell.readRootFile("/data/adb/modules/playintegrityfix/custom.pif.prop")
            ?: RootShell.readRootFile("/data/adb/modules/playintegrityfix/pif.prop")
            ?: RootShell.readRootFile("/data/adb/pif.prop")
        if (raw.isNullOrBlank()) {
            return mapOf("present" to false, "healthy" to false, "issues" to listOf("PIF config file missing"))
        }

        val kv = mutableMapOf<String, String>()
        raw.lineSequence().forEach { line ->
            val clean = line.trim()
            if (clean.isEmpty() || clean.startsWith("#") || '=' !in clean) return@forEach
            val k = clean.substringBefore('=').trim()
            val v = clean.substringAfter('=').trim()
            kv[k] = v
        }

        val fp = kv["FINGERPRINT"].orEmpty()
        val fpProduct = fp.split('/').getOrNull(1).orEmpty()
        val initSdk = kv["DEVICE_INITIAL_SDK_INT"]?.toIntOrNull()
        val patch = kv["SECURITY_PATCH"].orEmpty()
        val spoofProvider = kv["spoofProvider"].orEmpty().lowercase() in setOf("true", "1")
        val issues = mutableListOf<String>()

        if (initSdk != null && initSdk > 33) {
            issues.add("DEVICE_INITIAL_SDK_INT=$initSdk (>33) often breaks STRONG integrity; prefer panther_beta (33) or bluejay_beta (32)")
        }
        if (spoofProvider) {
            issues.add("spoofProvider=true breaks TrickyStore STRONG attestation")
        }
        if (deviceSdk >= 33) {
            val sv = (kv["spoofVendingBuild"] ?: kv["spoofVendingFinger"] ?: "false").lowercase()
            if (sv !in setOf("true", "1")) {
                issues.add("spoofVendingBuild / spoofVendingFinger is disabled")
            }
        }

        return mapOf(
            "present" to true,
            "model" to kv["MODEL"].orEmpty(),
            "product" to (kv["PRODUCT"] ?: fpProduct),
            "securityPatch" to patch,
            "initSdk" to (initSdk ?: -1),
            "healthy" to issues.isEmpty(),
            "issues" to issues,
        )
    }

    fun applyCleanPif(device: String = "panther", track: String = "auto"): Map<String, Any> {
        val cleanDevice = device.replace("_beta", "").trim().lowercase().ifEmpty { "panther" }
        val candidates = when (track) {
            "canary" -> listOf("$CANARY_RAW/$cleanDevice.pif.prop", "$DAIFUKU_RAW/$cleanDevice.pif.prop")
            else -> listOf("$DAIFUKU_RAW/$cleanDevice.pif.prop", "$CANARY_RAW/$cleanDevice.pif.prop")
        }

        var fetchedRaw: String? = null
        for (url in candidates) {
            val attempt = runCatching { ModuleProvisioner.httpGetString(url, 12000) }.getOrNull()
            if (!attempt.isNullOrBlank() && attempt.contains("FINGERPRINT=")) {
                fetchedRaw = attempt
                break
            }
        }
        if (fetchedRaw == null) {
            throw IllegalStateException("Failed to fetch Pixel $cleanDevice PIF profile from upstream")
        }

        val kv = linkedMapOf<String, String>()
        fetchedRaw.lineSequence().forEach { line ->
            val t = line.trim()
            if (t.isNotEmpty() && !t.startsWith("#") && '=' in t) {
                kv[t.substringBefore('=').trim()] = t.substringAfter('=').trim()
            }
        }
        val todayPatch = SimpleDateFormat("yyyy-MM-05", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(Date())
        val patch = kv["SECURITY_PATCH"] ?: todayPatch
        kv.putIfAbsent("DEVICE_INITIAL_SDK_INT", if (cleanDevice == "bluejay") "32" else "33")

        val isFork = RootShell.execSu(
            "[ -f /data/adb/modules/playintegrityfix/migrate.sh ] || [ -f /data/adb/modules/playintegrityfix/custom.pif.prop ]"
        ).ok

        if (isFork) {
            kv["spoofBuild"] = "1"
            kv["spoofProps"] = "1"
            kv["spoofProvider"] = "0"
            kv["spoofSignature"] = "0"
            kv["spoofVendingFinger"] = "1"
            kv["spoofVendingSdk"] = "0"
            kv["verboseLogs"] = "0"
            kv.remove("spoofVendingBuild")
            kv.remove("DEBUG")
            val text = kv.entries.joinToString("\n") { "${it.key}=${it.value}" } + "\n"
            RootShell.writeRootFile("/data/adb/modules/playintegrityfix/custom.pif.prop", text, "0644")
            RootShell.writeRootFile("/data/adb/custom.pif.prop", text, "0644")
        } else {
            kv["spoofBuild"] = "true"
            kv["spoofProps"] = "true"
            kv["spoofProvider"] = "false"
            kv["spoofSignature"] = "false"
            kv["spoofVendingBuild"] = "true"
            kv["spoofVendingSdk"] = "false"
            kv["DEBUG"] = "false"
            val text = kv.entries.joinToString("\n") { "${it.key}=${it.value}" } + "\n"
            RootShell.writeRootFile("/data/adb/modules/playintegrityfix/pif.prop", text, "0644")
            RootShell.writeRootFile("/data/adb/pif.prop", text, "0644")
        }

        if (Regex("\\d{4}-\\d{2}-\\d{2}").matches(patch)) {
            RootShell.writeRootFile(
                "/data/adb/tricky_store/security_patch.txt",
                "system=prop\nboot=$patch\nvendor=$patch\n",
                "0644",
            )
        }
        RootShell.execSu(
            "killall com.google.android.gms.unstable com.android.vending 2>/dev/null || true"
        )

        return mapOf(
            "success" to true,
            "product" to (kv["PRODUCT"] ?: "${cleanDevice}_beta"),
            "securityPatch" to patch,
            "format" to if (isFork) "custom.pif.prop" else "pif.prop",
        )
    }

    fun scanRuntimeLeaks(packages: List<String>? = null): List<Map<String, Any>> {
        val targets = (packages ?: listOf(
            "com.whatsapp",
            "com.android.vending",
            "com.google.android.gms.unstable",
            "com.ahd.jaib",
            "com.binance.dev",
        )).mapNotNull { runCatching { RootShell.validateIdentifier(it) }.getOrNull() }

        val quoted = targets.joinToString(" ") { RootShell.shQuote(it) }
        val res = RootShell.execSu(
            """
            for proc in $quoted; do
              p=${'$'}(pidof "${'$'}proc" 2>/dev/null | awk '{print ${'$'}1}')
              if [ -z "${'$'}p" ]; then
                echo "PROC|${'$'}proc|0||"
                continue
              fi
              maps=${'$'}(cat "/proc/${'$'}p/maps" 2>/dev/null | grep -iE 'magisk|zygisk|lsposed|xposed|shamiko|tricky|bootloaderspoofer|riru' | head -n 4 | tr '\n' ';')
              mnts=${'$'}(cat "/proc/${'$'}p/mountinfo" 2>/dev/null | grep -iE 'magisk|/data/adb|/debug_ramdisk|lsposed|KSU|APatch' | head -n 4 | tr '\n' ';')
              echo "PROC|${'$'}proc|${'$'}p|${'$'}maps|${'$'}mnts"
            done
            """.trimIndent(),
            timeoutMs = 12000L,
        )

        return res.stdout.lineSequence().mapNotNull { line ->
            if (!line.startsWith("PROC|")) return@mapNotNull null
            val p = line.split("|", limit = 5)
            if (p.size < 5) return@mapNotNull null
            val pid = p[2].toIntOrNull() ?: 0
            val mapHits = p[3].split(";").filter { it.isNotBlank() && LEAK_MAP_RE.containsMatchIn(it) }
            val mountHits = p[4].split(";").filter { it.isNotBlank() && LEAK_MOUNT_RE.containsMatchIn(it) }
            mapOf(
                "process" to p[1],
                "pid" to pid,
                "running" to (pid > 0),
                "clean" to (pid == 0 || (mapHits.isEmpty() && mountHits.isEmpty())),
                "mapLeaks" to mapHits,
                "mountLeaks" to mountHits,
            )
        }.toList()
    }

    private fun getThirdPartyPackageUids(): Map<String, Int> {
        val res = RootShell.execSu(
            """
            pkgs=${'$'}(pm list packages -3 2>/dev/null | sed 's/^package://' | tr '\n' ' ')
            awk -v list="${'$'}pkgs" 'BEGIN{split(list,a," "); for(i in a) need[a[i]]=1} (${'$'}1 in need){print ${'$'}1 "|" ${'$'}2}' /data/system/packages.list 2>/dev/null
            """.trimIndent()
        )
        val map = mutableMapOf<String, Int>()
        res.stdout.lineSequence().forEach { line ->
            val p = line.split("|")
            if (p.size == 2) {
                val uid = p[1].toIntOrNull()
                if (uid != null) map[p[0].trim()] = uid
            }
        }
        return map
    }

    private fun getPackageUid(pkg: String): Int? {
        val res = RootShell.execSu(
            "awk -v p=${RootShell.shQuote(pkg)} '${'$'}1==p{print ${'$'}2; exit}' /data/system/packages.list 2>/dev/null"
        )
        return res.stdout.trim().toIntOrNull()
    }
}

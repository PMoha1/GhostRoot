package com.pmoha1.ghostroot_app

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import java.util.concurrent.Executors

class AppInstallGuardReceiver : BroadcastReceiver() {
    companion object {
        private const val CHANNEL_ID = "ghostroot_guard"
        private val executor = Executors.newSingleThreadExecutor()
    }

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_PACKAGE_ADDED) return
        if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return

        val rawPkg = intent.data?.schemeSpecificPart ?: return
        val pkg = runCatching { RootShell.validateIdentifier(rawPkg) }.getOrNull() ?: return
        if (pkg == context.packageName) return

        val pendingResult = goAsync()
        executor.execute {
            try {
                handleNewPackage(context.applicationContext, pkg)
            } finally {
                pendingResult.finish()
            }
        }
    }

    private fun handleNewPackage(context: Context, pkg: String) {
        val guardActive = RootShell.execSu("[ -x ${RootShell.shQuote(StealthPolicyEngine.GUARD_SCRIPT_PATH)} ]").ok
        if (!guardActive) return

        val allowlist = StealthPolicyEngine.loadAllowlist()
        if (pkg in allowlist) return

        val pm = context.packageManager
        val appInfo = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(pkg, 0)
            }
        }.getOrNull() ?: return

        val label = pm.getApplicationLabel(appInfo)?.toString()?.ifBlank { pkg } ?: pkg
        val mfHits = AppDiscoveryEngine.inspectSingleApkManifest(appInfo.sourceDir)
        val wantsRoot = ("ACCESS_SUPERUSER" in mfHits) || (pkg in AppDiscoveryEngine.KNOWN_ROOT_UTILITIES)

        // Isolate new app immediately in Zero-Trust mode so banking/social apps never see root on first launch
        StealthPolicyEngine.setPackageRootAccess(context, pkg, allowRoot = false, forceStop = false)

        val title = if (wantsRoot) {
            "GhostRoot: $label قد يحتاج روتاً"
        } else {
            "GhostRoot: تم عزل $label تلقائياً"
        }
        val body = if (wantsRoot) {
            "تم عزله افتراضياً لحمايتك. افتح GhostRoot لمنحه صلاحية الروت عند الحاجة."
        } else {
            "تمت إضافته تلقائياً لقائمة العزل والحماية (Zero-Trust Default-Deny)."
        }

        notifyUser(context, pkg.hashCode(), title, body)
    }

    private fun notifyUser(context: Context, notifId: Int, title: String, body: String) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "GhostRoot Zero-Trust Guard",
                NotificationManager.IMPORTANCE_DEFAULT,
            )
            nm.createNotificationChannel(ch)
        }

        val launchIntent = context.packageManager.getLaunchIntentForPackage(context.packageName)
        val pi = launchIntent?.let {
            PendingIntent.getActivity(
                context,
                notifId,
                it,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        }

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            android.app.Notification.Builder(context, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            android.app.Notification.Builder(context)
        }
        builder.setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(title)
            .setContentText(body)
            .setAutoCancel(true)
        if (pi != null) builder.setContentIntent(pi)

        runCatching { nm.notify(notifId, builder.build()) }
    }
}

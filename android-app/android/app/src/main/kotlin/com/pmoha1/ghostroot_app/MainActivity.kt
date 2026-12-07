package com.pmoha1.ghostroot_app

import android.content.Intent
import android.os.Handler
import android.os.Looper
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.Executors

class MainActivity : FlutterActivity() {
    companion object {
        private const val CHANNEL = "com.pmoha1.ghostroot/engine"
    }

    private val executor = Executors.newCachedThreadPool()
    private val mainHandler = Handler(Looper.getMainLooper())

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL).setMethodCallHandler { call, result ->
            handleMethod(call, result)
        }
    }

    private fun handleMethod(call: MethodCall, result: MethodChannel.Result) {
        runAsync(result) {
            when (call.method) {
                "getDashboardSnapshot" -> {
                    val deep = call.argument<Boolean>("deepDex") ?: false
                    StealthPolicyEngine.buildDashboardSnapshot(applicationContext, deep)
                }
                "applyGlobalStealth" -> {
                    val prune = call.argument<Boolean>("pruneSuPolicies") ?: true
                    StealthPolicyEngine.applyGlobalStealth(applicationContext, pruneSuPolicies = prune)
                }
                "setPackageRootAccess" -> {
                    val pkg = call.argument<String>("packageName")
                        ?: throw IllegalArgumentException("packageName is required")
                    val allow = call.argument<Boolean>("allowRoot") ?: false
                    val forceStop = call.argument<Boolean>("forceStop") ?: true
                    StealthPolicyEngine.setPackageRootAccess(applicationContext, pkg, allow, forceStop)
                }
                "setBootGuard" -> {
                    val enabled = call.argument<Boolean>("enabled") ?: true
                    val ok = if (enabled) StealthPolicyEngine.enableBootGuard() else StealthPolicyEngine.disableBootGuard()
                    mapOf("success" to ok, "enabled" to enabled)
                }
                "setMagiskZygisk" -> {
                    val enabled = call.argument<Boolean>("enabled") ?: true
                    val res = ModuleProvisioner.setMagiskZygisk(enabled)
                    mapOf("success" to res.ok, "log" to (res.stdout + "\n" + res.stderr).trim())
                }
                "installModule" -> {
                    val key = call.argument<String>("moduleKey")
                        ?: throw IllegalArgumentException("moduleKey is required")
                    val dev = RootShell.detectDeviceRootInfo()
                    if (!dev.rootGranted) throw IllegalStateException("Root access is required")
                    ModuleProvisioner.installCatalogModule(applicationContext, key, dev.provider)
                }
                "inspectKeyboxCrl" -> {
                    StealthPolicyEngine.inspectKeybox(checkCrl = true)
                }
                "applyCleanPif" -> {
                    val dev = call.argument<String>("device") ?: "panther"
                    val track = call.argument<String>("track") ?: "auto"
                    StealthPolicyEngine.applyCleanPif(dev, track)
                }
                "scanRuntimeLeaks" -> {
                    val pkgs = call.argument<List<String>>("packages")
                    mapOf("processes" to StealthPolicyEngine.scanRuntimeLeaks(pkgs))
                }
                "launchPackage" -> {
                    val pkg = call.argument<String>("packageName")
                        ?: throw IllegalArgumentException("packageName is required")
                    val intent = packageManager.getLaunchIntentForPackage(pkg)
                    if (intent != null) {
                        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        startActivity(intent)
                        mapOf("launched" to true)
                    } else {
                        mapOf("launched" to false)
                    }
                }
                "rebootDevice" -> {
                    val res = RootShell.execSu("svc power reboot || reboot")
                    mapOf("success" to res.ok)
                }
                else -> throw NoSuchMethodException(call.method)
            }
        }
    }

    private fun runAsync(result: MethodChannel.Result, block: () -> Any?) {
        executor.execute {
            try {
                val data = block()
                mainHandler.post { result.success(data) }
            } catch (nsm: NoSuchMethodException) {
                mainHandler.post { result.notImplemented() }
            } catch (exc: Exception) {
                mainHandler.post {
                    result.error(
                        "GHOSTROOT_ERR",
                        exc.message ?: exc.javaClass.simpleName,
                        null,
                    )
                }
            }
        }
    }

    override fun onDestroy() {
        executor.shutdown()
        super.onDestroy()
    }
}

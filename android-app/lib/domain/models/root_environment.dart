import 'managed_app.dart';

enum RootProviderKind {
  magisk,
  kernelsu,
  apatch,
  unknown,
  none;

  static RootProviderKind fromId(String id) {
    switch (id.toLowerCase()) {
      case 'magisk':
        return RootProviderKind.magisk;
      case 'kernelsu':
        return RootProviderKind.kernelsu;
      case 'apatch':
        return RootProviderKind.apatch;
      case 'unknown':
        return RootProviderKind.unknown;
      default:
        return RootProviderKind.none;
    }
  }
}

class RecommendedModule {
  const RecommendedModule({
    required this.key,
    required this.displayName,
    required this.roleAr,
    required this.roleEn,
    required this.repoSlug,
    required this.installed,
    required this.enabled,
    required this.installedId,
    required this.version,
    required this.requiredForStealth,
  });

  final String key;
  final String displayName;
  final String roleAr;
  final String roleEn;
  final String repoSlug;
  final bool installed;
  final bool enabled;
  final String installedId;
  final String version;
  final bool requiredForStealth;

  factory RecommendedModule.fromMap(Map<Object?, Object?> map) {
    return RecommendedModule(
      key: map['key'] as String? ?? '',
      displayName: map['displayName'] as String? ?? '',
      roleAr: map['roleAr'] as String? ?? '',
      roleEn: map['roleEn'] as String? ?? '',
      repoSlug: map['repoSlug'] as String? ?? '',
      installed: map['installed'] as bool? ?? false,
      enabled: map['enabled'] as bool? ?? false,
      installedId: map['installedId'] as String? ?? '',
      version: map['version'] as String? ?? '',
      requiredForStealth: map['requiredForStealth'] as bool? ?? false,
    );
  }
}

class KeyboxHealth {
  const KeyboxHealth({
    required this.present,
    required this.valid,
    required this.algorithms,
    required this.leafSerial,
    required this.expired,
    required this.revoked,
    required this.crlChecked,
    required this.minHoursLeft,
    required this.error,
  });

  final bool present;
  final bool valid;
  final List<String> algorithms;
  final String leafSerial;
  final bool expired;
  final bool revoked;
  final bool crlChecked;
  final double minHoursLeft;
  final String error;

  factory KeyboxHealth.fromMap(Map<Object?, Object?> map) {
    final algs = map['algorithms'] as List<Object?>? ?? const [];
    return KeyboxHealth(
      present: map['present'] as bool? ?? false,
      valid: map['valid'] as bool? ?? false,
      algorithms: algs.map((e) => e.toString()).toList(),
      leafSerial: map['leafSerial'] as String? ?? '',
      expired: map['expired'] as bool? ?? false,
      revoked: map['revoked'] as bool? ?? false,
      crlChecked: map['crlChecked'] as bool? ?? false,
      minHoursLeft: (map['minHoursLeft'] as num?)?.toDouble() ?? 0.0,
      error: map['error'] as String? ?? '',
    );
  }
}

class PifHealth {
  const PifHealth({
    required this.present,
    required this.model,
    required this.product,
    required this.securityPatch,
    required this.initSdk,
    required this.healthy,
    required this.issues,
  });

  final bool present;
  final String model;
  final String product;
  final String securityPatch;
  final int initSdk;
  final bool healthy;
  final List<String> issues;

  factory PifHealth.fromMap(Map<Object?, Object?> map) {
    final rawIssues = map['issues'] as List<Object?>? ?? const [];
    return PifHealth(
      present: map['present'] as bool? ?? false,
      model: map['model'] as String? ?? '',
      product: map['product'] as String? ?? '',
      securityPatch: map['securityPatch'] as String? ?? '',
      initSdk: (map['initSdk'] as num?)?.toInt() ?? -1,
      healthy: map['healthy'] as bool? ?? false,
      issues: rawIssues.map((e) => e.toString()).toList(),
    );
  }
}

class RuntimeProcessLeak {
  const RuntimeProcessLeak({
    required this.process,
    required this.pid,
    required this.running,
    required this.clean,
    required this.mapLeaks,
    required this.mountLeaks,
  });

  final String process;
  final int pid;
  final bool running;
  final bool clean;
  final List<String> mapLeaks;
  final List<String> mountLeaks;

  factory RuntimeProcessLeak.fromMap(Map<Object?, Object?> map) {
    return RuntimeProcessLeak(
      process: map['process'] as String? ?? '',
      pid: (map['pid'] as num?)?.toInt() ?? 0,
      running: map['running'] as bool? ?? false,
      clean: map['clean'] as bool? ?? true,
      mapLeaks: (map['mapLeaks'] as List<Object?>? ?? const []).map((e) => e.toString()).toList(),
      mountLeaks: (map['mountLeaks'] as List<Object?>? ?? const []).map((e) => e.toString()).toList(),
    );
  }
}

class DashboardSnapshot {
  const DashboardSnapshot({
    required this.rootGranted,
    required this.provider,
    required this.providerDisplay,
    required this.providerVersion,
    required this.model,
    required this.device,
    required this.androidRelease,
    required this.sdkInt,
    required this.selinux,
    required this.bootHashSynced,
    required this.guardEnabled,
    required this.magiskZygisk,
    required this.magiskDenylistEnforced,
    required this.hasZygiskRuntime,
    required this.allowlist,
    required this.apps,
    required this.modules,
    required this.keybox,
    required this.pif,
  });

  final bool rootGranted;
  final RootProviderKind provider;
  final String providerDisplay;
  final String providerVersion;
  final String model;
  final String device;
  final String androidRelease;
  final int sdkInt;
  final String selinux;
  final bool bootHashSynced;
  final bool guardEnabled;
  final bool magiskZygisk;
  final bool magiskDenylistEnforced;
  final bool hasZygiskRuntime;
  final List<String> allowlist;
  final List<ManagedApp> apps;
  final List<RecommendedModule> modules;
  final KeyboxHealth keybox;
  final PifHealth pif;

  int get isolatedAppsCount => apps.where((a) => !a.hasRootExposure).length;
  int get allowedAppsCount => apps.where((a) => a.hasRootExposure).length;
  int get rootCandidatesCount => apps.where((a) => a.category == AppCategory.rootCandidate).length;
  int get missingRequiredModulesCount => modules.where((m) => m.requiredForStealth && !m.enabled).length;

  factory DashboardSnapshot.fromMap(Map<Object?, Object?> map) {
    final appsRaw = map['apps'] as List<Object?>? ?? const [];
    final allowRaw = map['allowlist'] as List<Object?>? ?? const [];
    final modulesMap = map['modules'] as Map<Object?, Object?>? ?? const {};
    final catalogRaw = modulesMap['catalog'] as List<Object?>? ?? const [];

    return DashboardSnapshot(
      rootGranted: map['rootGranted'] as bool? ?? false,
      provider: RootProviderKind.fromId(map['provider'] as String? ?? 'none'),
      providerDisplay: map['providerDisplay'] as String? ?? 'Unknown',
      providerVersion: map['providerVersion'] as String? ?? '',
      model: map['model'] as String? ?? '',
      device: map['device'] as String? ?? '',
      androidRelease: map['androidRelease'] as String? ?? '',
      sdkInt: (map['sdkInt'] as num?)?.toInt() ?? 0,
      selinux: map['selinux'] as String? ?? 'unknown',
      bootHashSynced: map['bootHashSynced'] as bool? ?? false,
      guardEnabled: map['guardEnabled'] as bool? ?? false,
      magiskZygisk: modulesMap['magiskZygisk'] as bool? ?? false,
      magiskDenylistEnforced: modulesMap['magiskDenylistEnforced'] as bool? ?? false,
      hasZygiskRuntime: modulesMap['hasZygiskRuntime'] as bool? ?? false,
      allowlist: allowRaw.map((e) => e.toString()).toList(),
      apps: appsRaw.whereType<Map<Object?, Object?>>().map(ManagedApp.fromMap).toList(),
      modules: catalogRaw.whereType<Map<Object?, Object?>>().map(RecommendedModule.fromMap).toList(),
      keybox: KeyboxHealth.fromMap(map['keybox'] as Map<Object?, Object?>? ?? const {}),
      pif: PifHealth.fromMap(map['pif'] as Map<Object?, Object?>? ?? const {}),
    );
  }
}

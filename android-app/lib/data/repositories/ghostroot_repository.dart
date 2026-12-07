import '../../domain/models/root_environment.dart';
import '../services/ghostroot_platform_service.dart';

class ModuleInstallOutcome {
  const ModuleInstallOutcome({
    required this.success,
    required this.moduleKey,
    required this.version,
    required this.rebootRequired,
    required this.log,
  });

  final bool success;
  final String moduleKey;
  final String version;
  final bool rebootRequired;
  final String log;
}

class GhostRootRepository {
  GhostRootRepository({required GhostRootPlatformService service}) : _service = service;

  final GhostRootPlatformService _service;

  Future<DashboardSnapshot> loadDashboard({bool deepDex = false}) async {
    final raw = await _service.getDashboardSnapshot(deepDex: deepDex);
    return DashboardSnapshot.fromMap(raw);
  }

  Future<Map<Object?, Object?>> lockSystemStealth({bool pruneSuPolicies = true}) =>
      _service.applyGlobalStealth(pruneSuPolicies: pruneSuPolicies);

  Future<Map<Object?, Object?>> setPackageRootAccess({
    required String packageName,
    required bool allowRoot,
    bool forceStop = true,
  }) =>
      _service.setPackageRootAccess(
        packageName: packageName,
        allowRoot: allowRoot,
        forceStop: forceStop,
      );

  Future<bool> setBootGuard(bool enabled) async {
    final res = await _service.setBootGuard(enabled: enabled);
    return res['success'] as bool? ?? false;
  }

  Future<bool> setMagiskZygisk(bool enabled) async {
    final res = await _service.setMagiskZygisk(enabled: enabled);
    return res['success'] as bool? ?? false;
  }

  Future<ModuleInstallOutcome> installModule(String moduleKey) async {
    final res = await _service.installModule(moduleKey: moduleKey);
    return ModuleInstallOutcome(
      success: res['success'] as bool? ?? false,
      moduleKey: res['moduleKey'] as String? ?? moduleKey,
      version: res['version'] as String? ?? '',
      rebootRequired: res['rebootRequired'] as bool? ?? false,
      log: res['log'] as String? ?? '',
    );
  }

  Future<KeyboxHealth> checkKeyboxWithCrl() async {
    final res = await _service.inspectKeyboxCrl();
    return KeyboxHealth.fromMap(res);
  }

  Future<Map<Object?, Object?>> applyCleanPif({
    String device = 'panther',
    String track = 'auto',
  }) =>
      _service.applyCleanPif(device: device, track: track);

  Future<List<RuntimeProcessLeak>> scanRuntimeLeaks({List<String>? packages}) async {
    final res = await _service.scanRuntimeLeaks(packages: packages);
    final rawList = res['processes'] as List<Object?>? ?? const [];
    return rawList.whereType<Map<Object?, Object?>>().map(RuntimeProcessLeak.fromMap).toList();
  }

  Future<bool> launchPackage(String packageName) => _service.launchPackage(packageName);

  Future<bool> rebootDevice() => _service.rebootDevice();
}

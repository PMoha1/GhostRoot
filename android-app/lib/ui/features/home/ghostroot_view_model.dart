import 'package:flutter/foundation.dart';
import '../../../data/repositories/ghostroot_repository.dart';
import '../../../domain/models/managed_app.dart';
import '../../../domain/models/root_environment.dart';

enum AppFilter { all, candidates, allowed, shizuku, isolated }

class GhostRootViewModel extends ChangeNotifier {
  GhostRootViewModel({required GhostRootRepository repository}) : _repo = repository;

  final GhostRootRepository _repo;

  DashboardSnapshot? snapshot;
  KeyboxHealth? liveKeyboxCrl;
  List<RuntimeProcessLeak> runtimeLeaks = const [];
  final List<String> consoleLogs = [];

  bool isLoading = false;
  bool isArabic = true;
  String? busyAction;
  String? errorMessage;
  bool rebootBanner = false;

  String searchQuery = '';
  AppFilter activeFilter = AppFilter.all;

  void toggleLanguage() {
    isArabic = !isArabic;
    notifyListeners();
  }

  void setSearchQuery(String query) {
    searchQuery = query.trim().toLowerCase();
    notifyListeners();
  }

  void setFilter(AppFilter filter) {
    activeFilter = filter;
    notifyListeners();
  }

  List<ManagedApp> get filteredApps {
    final all = snapshot?.apps ?? const [];
    return all.where((app) {
      final matchesFilter = switch (activeFilter) {
        AppFilter.all => true,
        AppFilter.candidates => app.category == AppCategory.rootCandidate,
        AppFilter.allowed => app.hasRootExposure,
        AppFilter.shizuku => app.category == AppCategory.shizuku,
        AppFilter.isolated => !app.hasRootExposure,
      };
      if (!matchesFilter) return false;
      if (searchQuery.isEmpty) return true;
      return app.label.toLowerCase().contains(searchQuery) ||
          app.packageName.toLowerCase().contains(searchQuery);
    }).toList();
  }

  void _log(String entry) {
    final ts = DateTime.now().toIso8601String().substring(11, 19);
    consoleLogs.insert(0, '[$ts] $entry');
    if (consoleLogs.length > 60) {
      consoleLogs.removeLast();
    }
  }

  Future<void> loadDashboard({bool deepDex = false}) async {
    isLoading = true;
    errorMessage = null;
    notifyListeners();
    try {
      final snap = await _repo.loadDashboard(deepDex: deepDex);
      snapshot = snap;
      liveKeyboxCrl ??= snap.keybox;
      _log(
        snap.rootGranted
            ? 'Synced ${snap.providerDisplay} (${snap.apps.length} apps, ${snap.isolatedAppsCount} isolated${deepDex ? ", deep DEX" : ""})'
            : 'Root access not yet granted',
      );
    } catch (e) {
      errorMessage = e.toString();
      _log('ERR: $e');
    } finally {
      isLoading = false;
      notifyListeners();
    }
  }

  Future<void> lockSystemStealth({bool pruneSuPolicies = true}) async {
    await _runBusy('lock', () async {
      final res = await _repo.lockSystemStealth(pruneSuPolicies: pruneSuPolicies);
      _log(
        'Zero-Trust Lock applied: isolated=${res['isolatedCount']}, trickyTargets=${res['trickyTargetsCount']}',
      );
      snapshot = await _repo.loadDashboard();
    });
  }

  Future<String?> toggleAppRoot(ManagedApp app, bool allowRoot) async {
    String? notice;
    await _runBusy('app:${app.packageName}', () async {
      final res = await _repo.setPackageRootAccess(
        packageName: app.packageName,
        allowRoot: allowRoot,
      );
      if (res['requiresKsuManagerProfile'] == true) {
        notice = isArabic
            ? 'ملاحظة KernelSU: تم تحديث allowlist وحارس النظام، كما قد يلزم تفعيل السماح من داخل تطبيق KernelSU Manager.'
            : 'KernelSU note: allowlist synced; please also toggle Superuser inside KernelSU Manager kernel profile.';
      }
      _log('${allowRoot ? "Allowed" : "Isolated"} ${app.packageName} (uid=${res['uid']})');
      snapshot = await _repo.loadDashboard();
    });
    return notice;
  }

  Future<void> toggleBootGuard(bool enabled) async {
    await _runBusy('guard', () async {
      await _repo.setBootGuard(enabled);
      _log('Boot & Install Guard ${enabled ? "ENABLED" : "DISABLED"}');
      snapshot = await _repo.loadDashboard();
    });
  }

  Future<void> toggleZygisk(bool enabled) async {
    await _runBusy('zygisk', () async {
      await _repo.setMagiskZygisk(enabled);
      rebootBanner = true;
      _log('Magisk Zygisk setting set to $enabled (reboot recommended)');
      snapshot = await _repo.loadDashboard();
    });
  }

  Future<ModuleInstallOutcome?> installModule(String moduleKey) async {
    ModuleInstallOutcome? outcome;
    await _runBusy('mod:$moduleKey', () async {
      outcome = await _repo.installModule(moduleKey);
      if (outcome?.rebootRequired == true) rebootBanner = true;
      _log('Module $moduleKey -> success=${outcome?.success} (${outcome?.version})');
      snapshot = await _repo.loadDashboard();
    });
    return outcome;
  }

  Future<void> checkKeyboxWithCrl() async {
    await _runBusy('crl', () async {
      liveKeyboxCrl = await _repo.checkKeyboxWithCrl();
      _log('Keybox CRL checked: valid=${liveKeyboxCrl?.valid}, revoked=${liveKeyboxCrl?.revoked}');
    });
  }

  Future<void> applyCleanPif(String device, {String track = 'auto'}) async {
    await _runBusy('pif', () async {
      final res = await _repo.applyCleanPif(device: device, track: track);
      _log('PIF applied: ${res['product']} (${res['format']}) patch=${res['securityPatch']}');
      snapshot = await _repo.loadDashboard();
    });
  }

  Future<void> scanRuntimeLeaks() async {
    await _runBusy('leaks', () async {
      runtimeLeaks = await _repo.scanRuntimeLeaks();
      final cleanCount = runtimeLeaks.where((e) => e.clean).length;
      _log('Runtime /proc leak scan: $cleanCount/${runtimeLeaks.length} clean');
    });
  }

  Future<bool> launchPackage(String packageName) => _repo.launchPackage(packageName);

  Future<void> rebootDevice() async {
    await _runBusy('reboot', () async {
      await _repo.rebootDevice();
    });
  }

  Future<void> _runBusy(String tag, Future<void> Function() task) async {
    busyAction = tag;
    errorMessage = null;
    notifyListeners();
    try {
      await task();
    } catch (e) {
      errorMessage = e.toString();
      _log('ERR ($tag): $e');
    } finally {
      busyAction = null;
      notifyListeners();
    }
  }
}

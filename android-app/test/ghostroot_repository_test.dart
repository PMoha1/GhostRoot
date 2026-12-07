import 'package:flutter_test/flutter_test.dart';
import 'package:ghostroot_app/data/repositories/ghostroot_repository.dart';
import 'package:ghostroot_app/data/services/ghostroot_platform_service.dart';
import 'package:ghostroot_app/domain/models/managed_app.dart';
import 'package:ghostroot_app/domain/models/root_environment.dart';
import 'package:ghostroot_app/ui/features/home/ghostroot_view_model.dart';

class FakeGhostRootService implements GhostRootPlatformService {
  bool guardEnabled = true;
  Set<String> allowlist = {'com.termux'};
  int lockCalls = 0;
  final List<String> installedModules = [];

  @override
  Future<Map<Object?, Object?>> getDashboardSnapshot({bool deepDex = false}) async {
    return {
      'rootGranted': true,
      'provider': 'magisk',
      'providerDisplay': 'Magisk',
      'providerVersion': '31.1:MAGISK:R (31100)',
      'model': 'Pixel 7 Pro',
      'device': 'cheetah',
      'androidRelease': '17',
      'sdkInt': 37,
      'selinux': 'Enforcing',
      'bootHashSynced': true,
      'guardEnabled': guardEnabled,
      'allowlist': allowlist.toList()..sort(),
      'modules': {
        'magiskZygisk': true,
        'magiskDenylistEnforced': false,
        'hasZygiskRuntime': true,
        'catalog': [
          {
            'key': 'zygisk_assistant',
            'displayName': 'Zygisk Assistant',
            'roleAr': 'إخفاء مسارات Zygisk',
            'roleEn': 'Hides Zygisk maps & mounts',
            'repoSlug': 'snake-4/Zygisk-Assistant',
            'installed': true,
            'enabled': true,
            'installedId': 'zygisk_assistant',
            'version': 'v2.1.4',
            'requiredForStealth': true,
          },
          {
            'key': 'tricky_store',
            'displayName': 'TrickyStoreOSS',
            'roleAr': 'شهادة Keystore',
            'roleEn': 'Keystore spoofing',
            'repoSlug': 'beakthoven/TrickyStoreOSS',
            'installed': installedModules.contains('tricky_store'),
            'enabled': installedModules.contains('tricky_store'),
            'installedId': '',
            'version': '',
            'requiredForStealth': true,
          },
        ],
      },
      'apps': [
        {
          'packageName': 'bin.mt.plus',
          'label': 'MT Manager',
          'uid': 10311,
          'versionName': '2.16.0',
          'iconPath': '',
          'category': allowlist.contains('bin.mt.plus') ? 'allowlisted' : 'root_candidate',
          'allowlisted': allowlist.contains('bin.mt.plus'),
          'suGranted': allowlist.contains('bin.mt.plus'),
          'isolated': !allowlist.contains('bin.mt.plus'),
          'trickyMode': 'NONE',
          'reasons': ['Manifest: ACCESS_SUPERUSER'],
        },
        {
          'packageName': 'com.termux',
          'label': 'Termux',
          'uid': 10341,
          'versionName': '0.118.0',
          'iconPath': '',
          'category': 'allowlisted',
          'allowlisted': true,
          'suGranted': true,
          'isolated': false,
          'trickyMode': 'NONE',
          'reasons': ['In GhostRoot allowlist'],
        },
        {
          'packageName': 'com.whatsapp',
          'label': 'WhatsApp',
          'uid': 10352,
          'versionName': '2.26.47.82',
          'iconPath': '',
          'category': 'stealth',
          'allowlisted': false,
          'suGranted': false,
          'isolated': true,
          'trickyMode': '!',
          'reasons': ['Protected / Anti-Root sensitive target'],
        },
      ],
      'keybox': {
        'present': true,
        'valid': true,
        'algorithms': ['ecdsa'],
        'leafSerial': 'a0ab418cd141fb00ff319888f3b76dac',
        'expired': false,
        'revoked': false,
        'crlChecked': true,
        'minHoursLeft': 79.3,
      },
      'pif': {
        'present': true,
        'model': 'Pixel 7',
        'product': 'panther_beta',
        'securityPatch': '2026-11-05',
        'initSdk': 33,
        'healthy': true,
        'issues': <String>[],
      },
    };
  }

  @override
  Future<Map<Object?, Object?>> applyGlobalStealth({bool pruneSuPolicies = true}) async {
    lockCalls++;
    return {'success': true, 'isolatedCount': 60, 'trickyTargetsCount': 64};
  }

  @override
  Future<Map<Object?, Object?>> setPackageRootAccess({
    required String packageName,
    required bool allowRoot,
    bool forceStop = true,
  }) async {
    if (allowRoot) {
      allowlist.add(packageName);
    } else {
      allowlist.remove(packageName);
    }
    return {'success': true, 'packageName': packageName, 'allowRoot': allowRoot, 'uid': 10311};
  }

  @override
  Future<Map<Object?, Object?>> setBootGuard({required bool enabled}) async {
    guardEnabled = enabled;
    return {'success': true, 'enabled': enabled};
  }

  @override
  Future<Map<Object?, Object?>> setMagiskZygisk({required bool enabled}) async => {'success': true};

  @override
  Future<Map<Object?, Object?>> installModule({required String moduleKey}) async {
    installedModules.add(moduleKey);
    return {
      'success': true,
      'moduleKey': moduleKey,
      'version': 'v3.1.0',
      'rebootRequired': true,
      'log': 'Installed cleanly',
    };
  }

  @override
  Future<Map<Object?, Object?>> inspectKeyboxCrl() async =>
      {'present': true, 'valid': true, 'crlChecked': true, 'revoked': false, 'leafSerial': 'a0ab418c'};

  @override
  Future<Map<Object?, Object?>> applyCleanPif({String device = 'panther', String track = 'auto'}) async =>
      {'success': true, 'product': '${device}_beta', 'securityPatch': '2026-11-05', 'format': 'pif.prop'};

  @override
  Future<Map<Object?, Object?>> scanRuntimeLeaks({List<String>? packages}) async => {
        'processes': [
          {'process': 'com.whatsapp', 'pid': 1880, 'running': true, 'clean': true, 'mapLeaks': [], 'mountLeaks': []},
        ]
      };

  @override
  Future<bool> launchPackage(String packageName) async => true;

  @override
  Future<bool> rebootDevice() async => true;
}

void main() {
  test('Repository and ViewModel parse snapshot, toggle root allowlist, and install modules', () async {
    final service = FakeGhostRootService();
    final repo = GhostRootRepository(service: service);
    final vm = GhostRootViewModel(repository: repo);

    await vm.loadDashboard();
    expect(vm.snapshot, isNotNull);
    expect(vm.snapshot!.provider, RootProviderKind.magisk);
    expect(vm.snapshot!.isolatedAppsCount, 2);
    expect(vm.snapshot!.rootCandidatesCount, 1);
    expect(vm.snapshot!.missingRequiredModulesCount, 1);

    final mtManager = vm.snapshot!.apps.firstWhere((a) => a.packageName == 'bin.mt.plus');
    expect(mtManager.category, AppCategory.rootCandidate);
    expect(mtManager.hasRootExposure, isFalse);

    await vm.toggleAppRoot(mtManager, true);
    expect(vm.snapshot!.allowedAppsCount, 2);
    expect(vm.snapshot!.isolatedAppsCount, 1);

    await vm.lockSystemStealth();
    expect(service.lockCalls, 1);

    final out = await vm.installModule('tricky_store');
    expect(out?.success, isTrue);
    expect(vm.rebootBanner, isTrue);
    expect(vm.snapshot!.missingRequiredModulesCount, 0);

    await vm.scanRuntimeLeaks();
    expect(vm.runtimeLeaks.length, 1);
    expect(vm.runtimeLeaks.first.clean, isTrue);
  });

  test('ViewModel search and category filters narrow apps properly', () async {
    final vm = GhostRootViewModel(repository: GhostRootRepository(service: FakeGhostRootService()));
    await vm.loadDashboard();

    vm.setFilter(AppFilter.candidates);
    expect(vm.filteredApps.map((a) => a.packageName), ['bin.mt.plus']);

    vm.setFilter(AppFilter.all);
    vm.setSearchQuery('whatsapp');
    expect(vm.filteredApps.map((a) => a.packageName), ['com.whatsapp']);
  });
}

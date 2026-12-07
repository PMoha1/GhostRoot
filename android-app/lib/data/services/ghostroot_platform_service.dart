import 'package:flutter/services.dart';

abstract class GhostRootPlatformService {
  Future<Map<Object?, Object?>> getDashboardSnapshot({bool deepDex = false});
  Future<Map<Object?, Object?>> applyGlobalStealth({bool pruneSuPolicies = true});
  Future<Map<Object?, Object?>> setPackageRootAccess({
    required String packageName,
    required bool allowRoot,
    bool forceStop = true,
  });
  Future<Map<Object?, Object?>> setBootGuard({required bool enabled});
  Future<Map<Object?, Object?>> setMagiskZygisk({required bool enabled});
  Future<Map<Object?, Object?>> installModule({required String moduleKey});
  Future<Map<Object?, Object?>> inspectKeyboxCrl();
  Future<Map<Object?, Object?>> applyCleanPif({String device = 'panther', String track = 'auto'});
  Future<Map<Object?, Object?>> scanRuntimeLeaks({List<String>? packages});
  Future<bool> launchPackage(String packageName);
  Future<bool> rebootDevice();
}

class MethodChannelGhostRootService implements GhostRootPlatformService {
  MethodChannelGhostRootService([MethodChannel? channel])
      : _channel = channel ?? const MethodChannel('com.pmoha1.ghostroot/engine');

  final MethodChannel _channel;

  Future<Map<Object?, Object?>> _invokeMap(String method, [Map<String, Object?>? args]) async {
    final res = await _channel.invokeMethod<Map<Object?, Object?>>(method, args);
    return res ?? const <Object?, Object?>{};
  }

  @override
  Future<Map<Object?, Object?>> getDashboardSnapshot({bool deepDex = false}) =>
      _invokeMap('getDashboardSnapshot', {'deepDex': deepDex});

  @override
  Future<Map<Object?, Object?>> applyGlobalStealth({bool pruneSuPolicies = true}) =>
      _invokeMap('applyGlobalStealth', {'pruneSuPolicies': pruneSuPolicies});

  @override
  Future<Map<Object?, Object?>> setPackageRootAccess({
    required String packageName,
    required bool allowRoot,
    bool forceStop = true,
  }) =>
      _invokeMap('setPackageRootAccess', {
        'packageName': packageName,
        'allowRoot': allowRoot,
        'forceStop': forceStop,
      });

  @override
  Future<Map<Object?, Object?>> setBootGuard({required bool enabled}) =>
      _invokeMap('setBootGuard', {'enabled': enabled});

  @override
  Future<Map<Object?, Object?>> setMagiskZygisk({required bool enabled}) =>
      _invokeMap('setMagiskZygisk', {'enabled': enabled});

  @override
  Future<Map<Object?, Object?>> installModule({required String moduleKey}) =>
      _invokeMap('installModule', {'moduleKey': moduleKey});

  @override
  Future<Map<Object?, Object?>> inspectKeyboxCrl() => _invokeMap('inspectKeyboxCrl');

  @override
  Future<Map<Object?, Object?>> applyCleanPif({String device = 'panther', String track = 'auto'}) =>
      _invokeMap('applyCleanPif', {'device': device, 'track': track});

  @override
  Future<Map<Object?, Object?>> scanRuntimeLeaks({List<String>? packages}) =>
      _invokeMap('scanRuntimeLeaks', packages == null ? null : {'packages': packages});

  @override
  Future<bool> launchPackage(String packageName) async {
    final res = await _invokeMap('launchPackage', {'packageName': packageName});
    return res['launched'] as bool? ?? false;
  }

  @override
  Future<bool> rebootDevice() async {
    final res = await _invokeMap('rebootDevice');
    return res['success'] as bool? ?? false;
  }
}

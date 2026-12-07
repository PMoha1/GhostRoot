enum AppCategory {
  allowlisted,
  rootCandidate,
  shizuku,
  xposed,
  stealth;

  static AppCategory fromString(String raw) {
    switch (raw) {
      case 'allowlisted':
        return AppCategory.allowlisted;
      case 'root_candidate':
        return AppCategory.rootCandidate;
      case 'shizuku':
        return AppCategory.shizuku;
      case 'xposed':
        return AppCategory.xposed;
      default:
        return AppCategory.stealth;
    }
  }
}

class ManagedApp {
  const ManagedApp({
    required this.packageName,
    required this.label,
    required this.uid,
    required this.versionName,
    required this.iconPath,
    required this.category,
    required this.allowlisted,
    required this.suGranted,
    required this.isolated,
    required this.trickyMode,
    required this.reasons,
  });

  final String packageName;
  final String label;
  final int uid;
  final String versionName;
  final String iconPath;
  final AppCategory category;
  final bool allowlisted;
  final bool suGranted;
  final bool isolated;
  final String trickyMode;
  final List<String> reasons;

  bool get hasRootExposure => allowlisted || suGranted;

  factory ManagedApp.fromMap(Map<Object?, Object?> map) {
    final reasonsRaw = map['reasons'] as List<Object?>? ?? const [];
    return ManagedApp(
      packageName: map['packageName'] as String? ?? '',
      label: map['label'] as String? ?? '',
      uid: (map['uid'] as num?)?.toInt() ?? -1,
      versionName: map['versionName'] as String? ?? '',
      iconPath: map['iconPath'] as String? ?? '',
      category: AppCategory.fromString(map['category'] as String? ?? 'stealth'),
      allowlisted: map['allowlisted'] as bool? ?? false,
      suGranted: map['suGranted'] as bool? ?? false,
      isolated: map['isolated'] as bool? ?? false,
      trickyMode: map['trickyMode'] as String? ?? 'NONE',
      reasons: reasonsRaw.map((e) => e.toString()).toList(),
    );
  }
}

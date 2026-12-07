class GhostStrings {
  GhostStrings(this.isArabic);

  final bool isArabic;

  String t(String ar, String en) => isArabic ? ar : en;

  String get appTitle => 'GhostRoot';
  String get subtitle => t('درع إخفاء الروت الذكي', 'Zero-Trust Root Stealth');

  String get navDashboard => t('المركز', 'Shield');
  String get navApps => t('التطبيقات', 'Apps');
  String get navModules => t('الموديولات', 'Modules');
  String get navDiagnostics => t('التشخيص', 'Audit');

  String get noRootTitle => t('صلاحية الروت غير ممنوحة', 'Root Permission Required');
  String get noRootBody => t(
        'امنح GhostRoot صلاحية Superuser (Magisk / KernelSU / APatch) ليتمكن من عزل التطبيقات وتكوين الوحدات مباشرة على الهاتف.',
        'Grant GhostRoot Superuser permission (Magisk / KernelSU / APatch) to isolate apps and manage stealth modules directly on device.',
      );
  String get retryRoot => t('إعادة فحص الروت', 'Retry Root Check');

  String get lockAllTitle => t('عزل كل النظام (Zero-Trust Lock)', 'Lock System Stealth (Zero-Trust)');
  String get lockAllDesc => t(
        'إخفاء الروت عن جميع التطبيقات وخدمات Google Play مع إبقاء قائمة السماح المختارة فقط.',
        'Hide root across all third-party apps and Play services while keeping only your allowlist exposed.',
      );

  String get isolatedApps => t('تطبيقات معزولة', 'Isolated Apps');
  String get allowedApps => t('تطبيقات بروت', 'Root Allowed');
  String get candidates => t('مرشحة للروت', 'Root Candidates');
  String get missingModules => t('وحدات ناقصة', 'Missing Modules');

  String get bootGuard => t('حارس الإقلاع والتطبيقات الجديدة', 'Boot & New-App Guard');
  String get bootGuardDesc => t(
        'عزل أي تطبيق جديد تلقائياً عند التثبيت وعند إعادة تشغيل الهاتف.',
        'Automatically isolate newly installed apps immediately and on every reboot.',
      );

  String get deepScan => t('فحص عميق (DEX)', 'Deep DEX Scan');
  String get searchApps => t('ابحث بالاسم أو الحزمة...', 'Search app or package...');

  String get filterAll => t('الكل', 'All');
  String get filterCandidates => t('تحتاج روت', 'Need Root');
  String get filterAllowed => t('مسموح لها', 'Allowed');
  String get filterShizuku => 'Shizuku';
  String get filterIsolated => t('معزولة', 'Isolated');

  String get installAuto => t('تثبيت تلقائي', 'Auto Install');
  String get installedOk => t('مثبّت ومفعّل', 'Active');
  String get rebootNow => t('إعادة التشغيل الآن', 'Reboot Device');

  String get checkCrl => t('فحص Keybox + Google CRL', 'Check Keybox & Google CRL');
  String get applyDaifuku => t('تطبيق Pixel 7 (Daifuku)', 'Apply Pixel 7 (Daifuku)');
  String get applyBluejay => t('تطبيق Pixel 6a (Canary)', 'Apply Pixel 6a (Canary)');
  String get scanProcs => t('فحص تسريبات العمليات (/proc)', 'Scan Process Leaks (/proc)');
}

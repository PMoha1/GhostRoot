<div align="center">

<img src="assets/ghostroot_logo.png" alt="GhostRoot Emblem" width="156" />

# 🛡️ GhostRoot

**Autonomous Android Zero-Trust Root Stealth, Hardware Keystore Attestation & Selective Superuser Isolation**  
*منظومة هجومية-دفاعية متكاملة (تطبيق أندرويد مستقل + مهارة وكلاء الذكاء الاصطناعي) لإخفاء الروت عن كامل نظام أندرويد وتطبيقات البنوك وواتساب وتحقيق Play Integrity STRONG، مع حصر صلاحيات الروت لتطبيقات محددة فقط عبر عمارة Zero-Trust Default-Deny.*

[![CI Status](https://github.com/PMoha1/GhostRoot/actions/workflows/ci.yml/badge.svg)](https://github.com/PMoha1/GhostRoot/actions/workflows/ci.yml)
[![Latest APK](https://img.shields.io/github/v/release/PMoha1/GhostRoot?label=Download%20APK&color=10B981&logo=android)](https://github.com/PMoha1/GhostRoot/releases/latest)
[![Root Engines](https://img.shields.io/badge/Engines-Magisk%20%7C%20KernelSU%20%7C%20APatch-06B6D4.svg)]()
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Author](https://img.shields.io/badge/Author-Mohammed%20Yaqeen%20(PMoha1)-red.svg)](https://github.com/PMoha1)
[![YouTube](https://img.shields.io/badge/YouTube-@PMoha1-red?logo=youtube)](https://youtube.com/@PMoha1)

</div>

---

## 📌 نظرة هندسية على المنظومة (System Architecture Overview)

تعمل **GhostRoot** بنموذج تحكم مزدوج (**Dual-Control Platform**) يجمع بين **تطبيق أندرويد أصيل يعمل مباشرة على الهاتف** و**مهارة قياسية لوكلاء الذكاء الاصطناعي (`Antigravity / Hermes Agent / Claude Code / Cursor`)**، ويشترك الطرفان في نفس طبقة السياسات (`/data/adb/ghostroot/allowlist.txt` وحارس الإقلاع `/data/adb/service.d/ghostroot_guard.sh`):

1. **إخفاء الروت الشامل (Zero-Trust Default-Deny Evasion):** عزل جميع تطبيقات المستخدم وحزم Google Play (`GMS / GSF / Play Store`) وبرامج المحافظ وواتساب عبر `Zygisk Assistant` + `Magisk DenyList (denylist=0)` / `APatch package_config` + `TrickyStoreOSS / TEESimulator` مع حارس إقلاع وحماية فورية للتطبيقات المثبتة حديثاً (`ACTION_PACKAGE_ADDED`).
2. **تصنيف الـ APK الذكي وقائمة السماح الحصرية (Autonomous APK Capability Classifier):** فحص `AndroidManifest.xml` (`ACCESS_SUPERUSER`, `xposedmodule`, `shizuku`) وملفات `classes*.dex` (`libsu` / `RootTools` / `RootShell` مقابل `RootBeer`) لاكتشاف التطبيقات التي تحتاج روتاً فعلياً وعزل البقية مع بقاء صلاحية `su` كاملة (`policy=2`) حصراً لـ `com.termux` وما توافق عليه.
3. **مثبّت الوحدات التلقائي (Zero-Friction Module Provisioner):** التحقق التلقائي من توفر `Zygisk Assistant` و`TrickyStoreOSS` و`PlayIntegrityFork` و`ReZygisk` وتنزيل وتثبيت أي وحدة ناقصة مباشرة عبر `magisk --install-module` أو `ksud module install` أو `apd module install`.
4. **تدقيق Keybox تشفيرياً وبصمات Play Integrity STRONG:** التحقق من سلسلة شهادات X.509 وتاريخ الانتهاء وقائمة الإلغاء الرسمية من Google (`android.googleapis.com/attestation/status`)، ومزامنة بصمات Pixel النظيفة (**`panther_beta` `daifuku` (`INIT_SDK=33`)** أو **`bluejay_beta` (`INIT_SDK=32`)**) و`boot_hash` و`security_patch.txt`.
5. **مسح تسريبات الذاكرة المباشر (`/proc/<pid>` Runtime Audit):** فحص `/proc/<pid>/maps` و`/proc/<pid>/mountinfo` وسكوب `LSPosed` لكشف أي حقن ART أو مسارات مكشوفة داخل `WhatsApp` وتطبيقات الدفع.

---

## 🚀 البدء السريع — اختر مسارك (Quick Start)

### المسار الأول: 📱 للمستخدم على الهاتف مباشرة (تطبيق GhostRoot بدون حاسوب)

1. حمّل ملف التطبيق الجاهز **`GhostRoot.apk`** من صفحة الإصدارات:
   👉 **[تحميل أحدث نسخة APK (GitHub Releases)](https://github.com/PMoha1/GhostRoot/releases/latest)**
2. ثبّت التطبيق على أي هاتف أندرويد مروت وامنحه صلاحية **Superuser** عند الفتح.
3. افتح تبويب **الموديولات (`Modules`)** للتأكد من جاهزية وحدات الإخفاء أو اضغط **"تثبيت تلقائي"** لتنزيل وتثبيت أي وحدة ناقصة ثم أعد التشغيل عند الطلب.
4. من تبويب **المركز (`Shield`)**:
   - اضغط **"تطبيق العزل الشامل الآن"** لعزل جميع التطبيقات وخدمات Google Play بضغطة واحدة.
   - فعّل **"حارس الإقلاع والتطبيقات الجديدة"** لعزل أي برنامج جديد تلقائياً فور تثبيته.
5. من تبويب **التطبيقات (`Apps`)**:
   - راجع قسم **"تحتاج روت (`Need Root`)"** المكتشفة تلقائياً (`MT Manager` وغيرها) وشغّل المفتاح فقط للتطبيقات التي تريد كشف الروت لها بجانب `Termux`.

---

### المسار الثاني: 🤖 لوكلاء الذكاء الاصطناعي ومهندسي الأمن (Autonomous CLI Skill)

#### التثبيت الفوري بأمر واحد:

**Linux & macOS:**
```bash
curl -sSL https://raw.githubusercontent.com/PMoha1/GhostRoot/main/install.sh | bash
```

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/PMoha1/GhostRoot/main/install.ps1 | iex
```

> يقوم المثبّت بنسخ المهارة إلى `~/.gemini/config/skills/ghostroot` وربطها تلقائياً بمسارات **Hermes Agent** و**Claude** وإضافة الأمر التنفيذي `ghostroot` إلى `PATH`.

#### مقطع تسليح أي وكيل ذكاء اصطناعي (Agent Prompt Snippet):
أعطِ وكيلك هذا التوجيه أو أرسل له رابط [`SKILL.md`](https://raw.githubusercontent.com/PMoha1/GhostRoot/main/SKILL.md) مباشرة:

```markdown
### 🛡️ GhostRoot Autonomous Stealth Skill:
- Audit the connected Android device first: `ghostroot audit`
- Discover which installed apps genuinely need root vs anti-root/Shizuku apps:
  `ghostroot discover-root --deep`
- Enforce Zero-Trust Default-Deny root stealth across ALL user apps & Google Play, leaving ONLY Termux in the allowlist:
  `ghostroot stealth-all --only com.termux --prune-su-policies`
- Allow an approved root package alongside Termux with persistent SU access while keeping all other apps isolated:
  `ghostroot allow <package>`
  `ghostroot revoke <package>`
- Enable boot-time auto-isolation guard for newly installed apps:
  `ghostroot guard enable`
- Validate keybox.xml against OpenSSL + Google Attestation CRL and verify runtime cleanliness:
  `ghostroot keybox-check`
  `ghostroot pif-apply --device panther --track auto`
  `ghostroot verify --ui-check`
```

---

## ⚙️ مصفوفة توافق محركات الروت (Root Engine Compatibility Matrix)

| القدرة الهندسية | **Magisk (27–31+)** | **APatch (`apd`)** | **KernelSU / KSU-Next (`ksud`)** |
|---|---|---|---|
| اكتشاف البيئة تلقائياً وعرض الحالة | ✅ كامل | ✅ كامل | ✅ كامل |
| تثبيت الوحدات المفقودة من GitHub تلقائياً | ✅ `magisk --install-module` | ✅ `apd module install` | ✅ `ksud module install` |
| عزل ملفات النظام وحماية `TrickyStore` + `boot_hash` + `PIF` | ✅ كامل | ✅ كامل | ✅ كامل |
| قائمة السماح المشتركة + حارس الإقلاع (`service.d`) | ✅ كامل | ✅ كامل | ✅ كامل |
| منح/سحب `su` وإخفاء التطبيقات برمجياً عبر GhostRoot | ✅ تلقائي (`magisk.db` + DenyList) | ✅ تلقائي (`/data/adb/ap/package_config`) | ⚠️ يتم تبديل `App Profile` يدوياً من `KernelSU Manager` (الكيرنل لا يوفّر CLI لـ `ksud`) |

---

## 🧠 المعمارية الهندسية (Zero-Trust Stealth Architecture)

```mermaid
flowchart TD
    A["Android Companion App / AI Agent CLI"] --> B["Root & Security Audit Layer (su / ADB)"]
    B --> C{"Shared Allowlist Policy (/data/adb/ghostroot/allowlist.txt)"}
    C -- "Allowlisted (e.g. com.termux)" --> D["Root Visible + Full SU Policy"]
    C -- "All Other User Apps + GMS / Play Store" --> E["Default-Deny Isolation + Boot & Install Guard"]
    E --> F["Zygisk Assistant (Unmount /data/adb & Hide Maps, denylist=0)"]
    E --> G["PlayIntegrityFix / Fork (panther_beta daifuku INIT_SDK<=33, spoofProvider=false)"]
    E --> H["TrickyStoreOSS / TEESimulator (! Generate Mode + Verified keybox.xml + boot_hash)"]
    F & G & H --> I["MEETS_BASIC + MEETS_DEVICE + MEETS_STRONG + Clean /proc/<pid>"]
```

### دليل حل المشكلات الميدانية (Troubleshooting Playbook)

| المشكلة الميدانية | السبب الهندسي الجذري | الحل الآلي في GhostRoot |
|---|---|---|
| فشل `Shamiko` على Magisk 30/31+ | ظهور `[❌ Unsupported environment]` وتعطل إخفاء المسارات | استبدال Shamiko بوحدة `Zygisk Assistant` مع إبقاء `Enforce DenyList = OFF` (`denylist=0`) |
| فشل `DEVICE` / `STRONG` رغم صحة Keybox | استخدام بصمات حديثة (`comet_beta` Pixel 9/10) أو `DEVICE_INITIAL_SDK_INT > 33` | تطبيق بصمة `panther_beta` (`daifuku`) أو `bluejay_beta` (`INIT_SDK <= 33`) ومزامنة `security_patch.txt` و`boot_hash` |
| رسالة واتساب `"يرجى تنزيل واتساب من الموقع الرسمي"` | فشل Play Integrity (`BASIC` فقط) أو استخدام رقم VoIP افتراضي محجوب (`+1 229`) أو حقن LSPosed في واتساب | تحقيق `DEVICE/STRONG` أولاً، استخدام رقم شريحة حقيقي، إزالة واتساب من LSPosed، وتنفيذ `ghostroot whatsapp-prep` |
| انكشاف تطبيقات جديدة فور التثبيت | بقاء التطبيق الجديد خارج DenyList و`target.txt` | تفعيل حارس الإقلاع (`ghostroot_guard.sh`) ومستقبل `PACKAGE_ADDED` داخل تطبيق GhostRoot |
| خطر مسح بيانات `GMS` أو `WhatsApp` | التصفير العشوائي يمحو حسابات Google أو المحادثات | حظر مسح `GMS` أو `WhatsApp` تلقائياً وتوفير أوامر فحص وعزل غير مدمرة |

---

## 🛠️ مرجع أوامر CLI السريع (`ghostroot`)

| الأمر | الوظيفة |
|---|---|
| `ghostroot audit [--json]` | تدقيق شامل: Magisk، DenyList، التطبيقات الحاملة للروت، `boot_hash`، صلاحية `keybox.xml` + Google CRL، بصمة `PIF`، سكوب `LSPosed`، وتسريبات `/proc/<pid>` |
| `ghostroot discover-root [--deep] [--json]` | فحص التطبيقات المثبتة عبر Manifest وDEX لاكتشاف التطبيقات التي تحتاج روتاً فعلياً وعرضها للموافقة |
| `ghostroot stealth-all --only com.termux --prune-su-policies` | إخفاء الروت عن **كامل الجوال** وخدمات Google Play مع إبقاء الصلاحية حصراً لـ `com.termux` |
| `ghostroot allow <pkg> [pkg...]` | إضافة تطبيق معتمد لقائمة السماح الدائمة بجانب `com.termux` ومنحه صلاحية `su` كاملة مع عزل باقي الهاتف |
| `ghostroot revoke <pkg> [pkg...]` | إزالة التطبيق من قائمة السماح وسحب `su` وإعادته للعزل الصارم فوراً |
| `ghostroot allowlist` | عرض التطبيقات الموجودة في `/data/adb/ghostroot/allowlist.txt` وسياسات Magisk النشطة |
| `ghostroot guard enable\|disable\|status` | تفعيل/تعطيل حارس الإقلاع (`ghostroot_guard.sh`) لعزل أي تطبيق جديد تلقائياً عند إعادة التشغيل |
| `ghostroot keybox-check [file]` | فحص سلسلة شهادات `keybox.xml` وتطابق المفتاح الخاص وتاريخ الانتهاء وحالة الإلغاء في Google CRL |
| `ghostroot keybox-push <file>` | التحقق التشفيري من Keybox قبل رفعه مع أخذ نسخة احتياطية وتصفير كاش المفاتيح |
| `ghostroot pif-apply [--device panther] [--track auto]` | جلب بصمة Pixel Clean (`panther_beta daifuku` افتراضياً) ومزامنة `security_patch.txt` |
| `ghostroot whatsapp-prep [--freeze-meta \| --unfreeze-meta]` | فحص جاهزية واتساب المستقلة مع خيار تجميد `Facebook Lite` و`Instagram` مؤقتاً أثناء التفعيل |
| `ghostroot verify [--ui-check]` | التحقق الحي من `/proc/<pid>/maps` و`mountinfo` وتشغيل واجهة `KeyAttestation` و`Play Integrity API Checker` |

---

## 📂 هيكل المستودع (Repository Structure)

```text
GhostRoot/
├── .github/workflows/ci.yml    # أتمتة اختبارات Python وFlutter وبناء APK على GitHub Actions
├── SKILL.md                    # تعريف المهارة القياسي لوكلاء Antigravity / Hermes / Claude
├── README.md                   # التوثيق الهندسي الكامل للمستخدمين والوكلاء
├── install.sh / install.ps1    # مثبّتات المهارة والـ CLI لأنظمة Linux / macOS / Windows
├── assets/                     # الشعار المتجهي وأيقونة التطبيق بدقة عالية
├── bin/                        # نقاط التشغيل التنفيذية (ghostroot / ghostroot.cmd)
├── scripts/
│   ├── ghostroot.py            # منسق ADB وسياسة Zero-Trust وعزل العمليات
│   ├── pif_keybox_lib.py       # محرك تدقيق X.509 / Google CRL وجلب بصمات PIF
│   └── root_discovery.py       # مصنف تطبيقات الروت عبر Manifest/DEX وحارس الإقلاع
├── tests/                      # اختبارات الوحدة للتحقق من الفلاتر والقواعد الأمنية
└── android-app/                # تطبيق Flutter + Native Kotlin الكامل للعمل بدون حاسوب
```

---

## ⚠️ إخلاء المسؤولية الأمنية (Operational Notice)

* لا يحتوي هذا المستودع على أي مفاتيح خاصة (`keybox.xml`) أو بيانات اعتماد مسربة؛ بل يوفر أدوات التدقيق التشفيري والتحقق من الإلغاء والأتمتة الهندسية لبيئات الاختبار والتشغيل الخاصة بالمستخدم.
* مصمم لأغراض البحث الأمني، وإدارة الأنظمة المملوكة للمستخدم، والتحقق من امتثال تطبيقات الجوال عبر ADB أو مباشرة على الجهاز.

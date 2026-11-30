# 🛡️ GhostRoot

<div align="center">

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python](https://img.shields.io/badge/Python-3.10%2B-brightgreen.svg)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Android%2013--17%20%7C%20Linux%20%7C%20Windows-orange.svg)]()
[![Author](https://img.shields.io/badge/Author-Mohammed%20Yaqeen%20(PMoha1)-red.svg)](https://github.com/PMoha1)
[![YouTube](https://img.shields.io/badge/YouTube-@PMoha1-red?logo=youtube)](https://youtube.com/@PMoha1)

**Autonomous Android Zero-Trust Root Stealth, Hardware Keystore Attestation & Selective Superuser Isolation**  
*مهارة وأداة هندسية متقدمة لوكلاء الذكاء الاصطناعي لإخفاء الروت عن كامل نظام أندرويد وتطبيقات البنوك وواتساب وتحقيق Play Integrity STRONG، مع حصر صلاحيات الروت لتطبيقات محددة فقط مثل Termux.*

</div>

---

## 📌 نبذة عن المشروع (Overview)

**GhostRoot** هو محرك أتمتة ومهارة قياسية لوكلاء الذكاء الاصطناعي (**Antigravity / Hermes Agent / Claude Code / Cursor**) يحوّل إدارة إخفاء الروت في أندرويد من خطوات يدوية متفرقة إلى معمارية **Zero-Trust Default-Deny**:

1. **إخفاء الروت عن النظام والتطبيقات بالكامل (Default-Deny Root Stealth):** عزل جميع تطبيقات المستخدم وخدمات Google Play (`GMS / GSF / Play Store`) وبرامج المحافظ وواتساب تلقائياً عبر `Zygisk Assistant` + `Magisk DenyList (denylist=0)` + `TrickyStoreOSS / TEESimulator`.
2. **صلاحية روت حصرية لتطبيقات محددة فقط (Selective Allowlist):** إبقاء الروت مكشوفاً حصراً لتطبيق معين مثل `com.termux` فقط (مع منح أو سحب الصلاحية لأي تطبيق آخر بأمر واحد وقت الحاجة دون كشف الروت لباقي النظام).
3. **التحقق التشفيري من Keybox و Play Integrity STRONG:** فحص سلاسل X.509 وتاريخ الصلاحية ومطابقة المفتاح الخاص وقائمة الإلغاء الرسمية من Google (`android.googleapis.com/attestation/status`) قبل النشر، ومزامنة بصمة **Pixel 6a Canary (`bluejay_beta`, `DEVICE_INITIAL_SDK_INT=32`)** لتجاوز فحص Google Android 13–17.
4. **كشف تسريبات الذاكرة وحقن Xposed/LSPosed:** فحص `/proc/<pid>/maps` و`/proc/<pid>/mountinfo` وتدقيق قواعد `modules_config.db` لمنع تسرب حقن ART داخل `WhatsApp` وتطبيقات الدفع.

---

## ⚡ التثبيت الفوري لأي وكيل ذكاء اصطناعي (One-Liner Agent Install)

### 🐧 Linux & macOS:
```bash
curl -sSL https://raw.githubusercontent.com/PMoha1/GhostRoot/main/install.sh | bash
```

### 🪟 Windows (PowerShell):
```powershell
irm https://raw.githubusercontent.com/PMoha1/GhostRoot/main/install.ps1 | iex
```

> يقوم المثبّت بنسخ المهارة إلى `~/.gemini/config/skills/ghostroot` وربطها تلقائياً بمسارات مهارات **Hermes Agent** و**Claude** وتثبيت الأمر التنفيذي `ghostroot` في PATH.

---

## 🤖 تسليح أي وكيل ذكاء اصطناعي (Agent Prompt Snippet)

إذا كنت تستخدم وكيلاً خارجياً، انسخ المقطع التالي إلى تعليمات الوكيل أو أرسل رابط `SKILL.md` مباشرة:

```markdown
### 🛡️ GhostRoot Autonomous Stealth Skill:
- Always audit the connected Android device first: `ghostroot audit`
- Enforce Zero-Trust Default-Deny root stealth across ALL user apps & Google Play, leaving ONLY Termux with root access:
  `ghostroot stealth-all --only com.termux --prune-su-policies`
- Grant temporary root to a single package on demand, then re-isolate immediately:
  `ghostroot grant <package> --auto-su --restart`
  `ghostroot isolate <package> --revoke-su`
- Validate keybox.xml against OpenSSL + Google Attestation CRL and verify live process cleanliness:
  `ghostroot keybox-check`
  `ghostroot pif-apply --device bluejay`
  `ghostroot verify --ui-check`
```

---

## 🧠 المعمارية الهندسية (Zero-Trust Stealth Architecture)

```mermaid
flowchart TD
    A["AI Agent / CLI (ghostroot)"] --> B["ADB + Root Audit Layer"]
    B --> C{"Policy Engine (Default-Deny)"}
    C -- "Allowlisted (e.g. com.termux)" --> D["Root Visible + SU Policy Allowed"]
    C -- "All Other User Apps + GMS/Vending" --> E["Magisk DenyList (Enforce OFF / denylist=0)"]
    E --> F["Zygisk Assistant: Unmount /data/adb & Hide Maps"]
    E --> G["PlayIntegrityFix (bluejay_beta INIT_SDK=32, spoofProvider=false)"]
    E --> H["TrickyStoreOSS / TEESimulator (! Generate Mode + Verified keybox.xml)"]
    F & G & H --> I["Play Integrity BASIC + DEVICE + STRONG + Clean /proc/<pid>"]
```

### لماذا تفشل الحلول التقليدية على أندرويد 14–17 (وما الذي يعالجه GhostRoot)؟

| المشكلة الميدانية | السبب الهندسي الجذري | الحل الآلي في GhostRoot |
|---|---|---|
| فشل `Shamiko` على Magisk 30/31+ | ظهور `[❌ Unsupported environment]` وتعطل إخفاء المسارات | التحقق من توافق بيئة Zygisk والعمل مع `Zygisk Assistant` مع `denylist=0` |
| فشل `DEVICE` / `STRONG` رغم صحة Keybox | استخدام بصمات حديثة (`comet_beta` Pixel 9/10) أو `DEVICE_INITIAL_SDK_INT > 32` | جلب بصمة `bluejay_beta` (`Pixel 6a`, `DEVICE_INITIAL_SDK_INT=32`) ومزامنة `security_patch.txt` و`boot_hash` |
| حقن Xposed داخل `WhatsApp` | بقاء `BootloaderSpoofer` مفعلاً على واتساب رغم وجود `TrickyStoreOSS` | كشف وحدات LSPosed المحقونة في تطبيقات الدفع وواتساب (`inspect_lsposed_scope`) |
| انكشاف التطبيقات المثبتة لاحقاً | تثبيت تطبيق جديد (مثل WhatsApp Business) يتركه خارج DenyList و`target.txt` | رصد التطبيقات غير المعزولة فوراً عبر `audit` وإغلاقها بأمر `stealth-all` |
| خطر مسح بيانات `GMS` أو `WhatsApp` | التصفير العشوائي يفقد حسابات Google وجلسات المستخدم | حظر مسح `GMS` و`WhatsApp` وتوفير أوامر عزل وتجميد Meta SSO بشكل غير مدمر |

---

## 🛠️ مرجع الأوامر السريع (CLI Reference)

| الأمر | الوظيفة |
|---|---|
| `ghostroot audit [--json]` | تدقيق شامل: Magisk، DenyList، التطبيقات الحاملة للروت، `boot_hash`، صلاحية `keybox.xml` + Google CRL، بصمة `PIF`، سكوب `LSPosed`، وتسريبات `/proc/<pid>` |
| `ghostroot stealth-all --only com.termux --prune-su-policies` | إخفاء الروت عن **كامل الجوال** وخدمات Google Play مع إبقاء الصلاحية حصراً لـ `com.termux` (واستثناء تطبيق Magisk المخفي تلقائياً) |
| `ghostroot stealth-all [--allow pkg1,pkg2]` | إخفاء الروت عن جميع التطبيقات مع استثناء حزم الإدارة الافتراضية (`Termux`, `LSPosed`, `Shizuku`) |
| `ghostroot grant <pkg> [--auto-su] [--restart]` | كشف الروت مؤقتاً أو دائماً لتطبيق **واحد فقط** حسب الحاجة دون كشفه لبقية النظام |
| `ghostroot isolate <pkg> [--generate] [--revoke-su]` | إعادة عزل التطبيق داخل `DenyList` و`TrickyStore` وسحب صلاحية `su` فوراً |
| `ghostroot keybox-check [file]` | فحص سلسلة شهادات `keybox.xml` وتطابق المفتاح الخاص وتاريخ الانتهاء وحالة الإلغاء في CRL |
| `ghostroot keybox-push <file>` | التحقق التشفيري من Keybox قبل رفعه مع أخذ نسخة احتياطية وتصفير كاش المفاتيح |
| `ghostroot pif-apply --device bluejay` | جلب بصمة Pixel 6a Canary النظيفة من المضيف ومزامنة `security_patch.txt` دون إهدار بيانات الهاتف |
| `ghostroot whatsapp-prep [--freeze-meta \| --unfreeze-meta]` | فحص جاهزية واتساب المستقلة مع خيار تجميد `Facebook Lite` و`Instagram` مؤقتاً أثناء رمز التحقق |
| `ghostroot verify [--ui-check]` | التحقق الحي من `/proc/<pid>/maps` و`mountinfo` وتشغيل واجهة `KeyAttestation` و`Play Integrity API Checker` |

---

## 📂 هيكل المستودع (Repository Structure)

```text
GhostRoot/
├── SKILL.md                    # تعريف المهارة القياسي لوكلاء Antigravity / Hermes / Claude
├── README.md                   # التوثيق الهندسي الكامل
├── install.sh                  # مثبّت الأنظمة Unix / Linux / macOS
├── install.ps1                 # مثبّت أنظمة Windows PowerShell
├── LICENSE                     # رخصة Apache 2.0
├── bin/
│   ├── ghostroot               # نقطة التشغيل التنفيذية (Linux/macOS)
│   └── ghostroot.cmd           # نقطة التشغيل التنفيذية (Windows)
├── scripts/
│   ├── ghostroot.py            # منسق ADB وسياسة Zero-Trust وعزل العمليات
│   └── pif_keybox_lib.py       # محرك تدقيق X.509 / Google CRL وجلب بصمات PIF
└── tests/
    └── test_ghostroot.py       # اختبارات الوحدة للتحقق من الفلاتر والقواعد الأمنية
```

---

## ⚠️ إخلاء المسؤولية الأمنية (Operational Notice)

* لا يحتوي هذا المستودع على أي مفاتيح خاصة (`keybox.xml`) أو بيانات اعتماد مسربة؛ بل يوفر أدوات التدقيق التشفيري والتحقق من الإلغاء والأتمتة الهندسية لبيئات الاختبار والتشغيل الخاصة بالمستخدم.
* مصمم لأغراض البحث الأمني، وإدارة الأنظمة المملوكة للمستخدم، والتحقق من امتثال تطبيقات الجوال عبر ADB.

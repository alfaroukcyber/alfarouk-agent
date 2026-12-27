# وكيل الفاروق (`alfarouk_agent`)

وكيل ذكي محلي (وجاهز للأتمتة لاحقاً على GitHub Actions) يكتشف أسرع مشاريع GitHub الصاعدة حسب ذوقك، **ويفحص الكود الفعلي والأمان والاعتماديات والـ Bugs** قبل يرشح لك أي أداة، ويرسل لك تقريراً عربياً واضحاً على تيليجرام.

## المسارات الأربعة
1. **بدائل ويندوز السريعة:** مثل `Ray-lea/Argus` و `gelenmedya/rustyfiles` (Rust / GPUI / Tauri / Zig / C++ / Go).
2. **أدوات المطورين والنظام لويندوز:** Terminals، Launchers، مراقبة الشبكة والأقراص، CLI/GUI.
3. **ذكاء اصطناعي ووكلاء عمليون:** بدون wrappers فارغة فوق API مدفوع.
4. **الأمن السيبراني:** أدوات فحص، OSINT، شبكة، خصوصية، وتحليل حقيقية.

## البنية
- `config.yaml`: المسارات، الفلاتر، حدود التقرير اليومي، وحدود فحص الكود.
- `alfarouk_agent/github_client.py`: جلب البيانات، شجرة الملفات، README، الإصدار الأخير، والـ Issues المفتوحة (الـ Bugs).
- `alfarouk_agent/code_auditor.py`: **فحص ثابت (Static Audit)** يكشف الأنماط المشبوهة (`file:line`)، التنفيذ المخفي، الاستمرارية في ويندوز (IFEO/Run/Registry)، Telemetry/Webhooks، الملفات التنفيذية المجمّعة داخل السورس، الاعتماديات، وسكريبتات `postinstall`.
- `alfarouk_agent/evaluator.py`: ناقد ذكاء اصطناعي (Gemini افتراضياً أو أي API متوافق مع OpenAI) + وضع فحص ثابت محلي بدون مفتاح AI.
- `alfarouk_agent/db.py`: SQLite لتخزين لقطات النجوم، قياس النمو الحقيقي، منع التكرار، وحفظ تفضيلاتك (`feedback`).
- `alfarouk_agent/telegram_notifier.py`: إرسال كروت عربية واضحة لتيليجرام + حفظ أرشيف Markdown في `reports/`.
- `.github/workflows/daily.yml`: جاهز للتفعيل السحابي لاحقاً بعد نجاح التجربة المحلية.

## 1) التثبيت المحلي (ويندوز)
```powershell
pip install -r requirements.txt
Copy-Item .env.example .env
```

## 2) التشغيل والتجربة فوراً (بدون أي مفاتيح!)
فحص أي مستودع محدد مباشرة (يعرض شرحاً + فحص الكود والاعتماديات والأخطاء):
```powershell
python -m alfarouk_agent audit Ray-lea/Argus --no-ai
```

تجربة جولة اكتشاف محلية بدون إرسال لتيليجرام:
```powershell
python -m alfarouk_agent run --dry-run --no-ai --limit 3
```

## 3) تفعيل الذكاء الاصطناعي وتيليجرام محلياً
افتح ملف `.env` واملأ القيم (ولا تشارك هذا الملف مع أحد):
- **`GEMINI_API_KEY`**: أنشئ مفتاحاً مجانياً من [Google AI Studio](https://aistudio.google.com/).
- **`GITHUB_TOKEN`** (اختياري لكن يُنصح به): Token قراءة فقط لرفع الحد من 60 إلى 5000 طلب في الساعة.
- **`TELEGRAM_BOT_TOKEN`**: من `@BotFather` في تيليجرام (أمر `/newbot`).
- **`TELEGRAM_CHAT_ID`**: افتح محادثة مع بوتك واضغط Start، ثم اعرف رقمك من `@userinfobot`.

اختبر اتصال تيليجرام:
```powershell
python -m alfarouk_agent test-telegram
```

ثم شغّل الجولة الكاملة:
```powershell
python -m alfarouk_agent run --dry-run   # معاينة كاملة مع AI بدون إرسال
python -m alfarouk_agent run             # إرسال فعلي لتيليجرام
```

## 4) تحسين ذوق الوكيل مع الوقت
```powershell
python -m alfarouk_agent feedback Ray-lea/Argus like "بديل ويندوز سريع بـ Rust"
python -m alfarouk_agent feedback owner/some-wrapper dislike "مجرد واجهة فوق API مدفوع"
python -m alfarouk_agent stats
```

## 5) مكتبة الفاروق (Telegram Mini App) والاستضافة المجانية 24/7
بدلاً من تراكم 90+ رسالة في تيليجرام، يصدر الوكيل تلقائياً ملف **`miniapp/catalog.json`** (آمن تماماً: يحتوي بيانات المستودعات العامة فقط وبدون أي أسرار!).

### معاينتها محلياً الآن على جهازك:
```powershell
python -m alfarouk_agent export-catalog
python -m alfarouk_agent serve-miniapp
```
ثم افتح `http://127.0.0.1:8765/` في المتصفح (أو اضغط `F12` ثم وضع الآيفون لرؤية التصميم الحقيقي!).

### رفعها مجاناً 24 ساعة عبر **GitHub Actions + Cloudflare Pages** (بدون بطاقة بنكية):
1. أنشئ حساباً مجانياً في [Cloudflare](https://dash.cloudflare.com/) → **Workers & Pages** → **Create** → **Pages** → **Direct Upload** وأنشئ مشروعاً باسم مثل `alfarouk-vault` (ستحصل على رابط `https://alfarouk-vault.pages.dev`).
2. أنشئ API Token من **My Profile → API Tokens** بصلاحية **Cloudflare Pages: Edit**، وانسخ `Account ID`.
3. ارفع هذا المشروع إلى مستودع **خاص (Private)** على GitHub (تأكد أن `.env` غير مرفوع — محمي بـ `.gitignore`).
4. في إعدادات المستودع على GitHub (`Settings → Secrets and variables → Actions`):
   - **Secrets:** `GEMINI_API_KEY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `GH_PAT` (اختياري), `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`
   - **Variables:** `CF_PAGES_PROJECT` (مثلاً `alfarouk-vault`), `MINIAPP_URL` (مثلاً `https://alfarouk-vault.pages.dev`)
5. احذف علامة `#` من سطري `schedule` في `.github/workflows/daily.yml` — وبس!
   كل يوم الساعة 9 صباحاً سيبحث الوكيل عن 9 أدوات، يحدّث **مكتبة الفاروق** تلقائياً، ويرسل لك **رسالة ملخص واحدة فقط** فيها زر **`📚 فتح مكتبة الفاروق`**.

## تنويه أمني مهم
الفحص الثابت يكشف الإشارات المشبوهة، الاعتماديات الخارجية، وسكريبتات التثبيت/الصلاحيات بوضوح، لكنه **لا يضمن الأمان 100%** ولا يغني عن فحص يدوي أعمق أو تشغيل الملفات التنفيذية غير الموثوقة في بيئة معزولة (Sandbox / VM).

# uaoxxx

> **الحالة بعد الدمج (W-04):** `main` المنشور عند `99dc340`
> (دمج PR #5 في 2026-12-28، نموذج أوّلي موقّع لا استيفاء M0).
> فرع `audit-r7-remediation` المحلي متقدم على `main` وقفل
> `kernel.lock` عليه بلا توقيع صالح، فيلزم إعادة توقيع مالك
> قبل أي إقلاع رسمي أو دمج لاحق؛ لا ادعاء جاهزية للفرع.
>
> **حالة الإصدار 9 (2026-12-28، T-02، لقطة قبل الدمج):** رأس
> الفرع المنشور عندئذٍ `ec23b66` **موقّع من المالك**:
> `kernel.lock` (بصمة `5f1601a7…`) يتحقق بالمفتاح المثبّت في
> الكود (`66b113a4…`)، والإقلاع الرسمي يعمل دون
> `--skip-kernel-lock`، وCI أخضر على 3.11 و3.12 و3.13
> (تشغيل 52333468720؛ 637 اختبارًا بلا فشل، تغطية 79%)،
> و`release-check.sh` بوضع 100755 على المنشور (`bee9074`،
> وضع فقط بلا تغيير محتوى). هذه أرقام تشغيل CI المذكور؛
> لا أثر موقّعًا داخل المستودع لتحقق مستقل منها (تدقيق __25
> M-09)، فلا تُقرأ شهادةَ مدقق.
> هذا نموذج أوّلي موقّع لا استيفاء M0: هدف v3 غير متحقق
> وM0–M8 كلها No-Go، وS-04b مفتوح، وHF بلا تحديث (R-10).
> حالة الإصدار 8 السابقة (رأس `e4ac68d` الأحمر والقفل غير
> الموقّع عندئذٍ) لقطة تاريخية في `docs/AUDIT_REMEDIATION.md`
> قسمي الإصدارين 8 و9. أي تعديل على `src/uaoxxx` أو
> `web/index.html` يُبطل التوقيع ويستلزم توقيع مالك جديدًا.
>
> **التعريف المعياري (S-06، ملزم):** uaoxxx **نظام حوكمة سلطة
> وتنفيذ تكيفي محكوم (Governed Authority & Adaptive Execution
> System)** بمعنى v3: عملية سلطة مستقلة بثوابت دستورية ستة
> (INV-01..INV-06) وغلاف تنفيذي مرن عبر عقود تشفيرية وحارس خروج.
> الاستعارات البيولوجية ليست وصفًا معياريًا ولا التزامات
> هندسية بنص v3، ولا تُستخدم في متن هذا الملف وصفًا للنظام
> (S-06).
>
> **التعلم الحالي ليس تعلم v3 (S-05):** المنفّذ سجلات تشديد/إرخاء
> + Shadow Replay على قرارات مسجلة + نماذج لوجستية اقتراح/ترتيب
> فقط (بلا `latest` معتمد، التشغيل بالقواعد). لا Typed Rule DSL
> ولا AST/SMT ولا Cold-Start ولا L-0/L-1/L-2 بمعاني v3 ولا
> Golden Set موقّعة — التفصيل وجدول التعارض في
> `docs/V3_CONFLICTS.md`، وحالة البوابات في `docs/GATES.md`.
> عقود v3 الستة مثبّتة في `contracts/v3/`؛ الأربعة M1 لها
> مخرجات رسمية تجتاز مخططاتها، وlearning/shell خارج M1 صراحة.
> إعادة الإنتاج: `PYTHONPATH=src:. .venv/bin/python scripts/verify_roadmap.py`

نظام حوكمة سلطة وتنفيذ تكيفي محكوم: نواة سلطة **مقفلة بالتوقيع**
(ملفاتها مثبتة ببصمة `kernel.lock`
الموقّعة من المالك، والإقلاع الرسمي يرفض اختلاف الملفات عن القفل ما دام
المفتاح العام المثبّت في الكود كما هو — ليست immutable بنيويًا، ولا تحمي
من كاتب الملفات: من يكتب الشجرة يستطيع استبدال المفتاح المثبّت نفسه
(داخل الملفات المقفلة) وإعادة القفل والتوقيع بمفتاحه فيقلع النظام؛
المرجع الخارجي الوحيد مقارنة CI لمتغير `KERNEL_LOCK_PUBKEY`، وهي لا
تحدث وقت التشغيل. الحماية إذن من التعديل العرضي ومن غير الكاتب،
والتحكم بالبيئة/الكتابة حدّ مقبول بقرار مالك (بند 21). تتغير بـcommit
ثم إعادة قفل وتوقيع مالك، L-15)، وغلاف تنفيذي قابل للتكيّف حسب
السياق، وبوابة قرار تفصل السلطة عن التنفيذ، وسلسلة تدقيق،
و**تعلّم/تطوّر/تحوّر** بوصفه البُعد السابع في التصميم — والمنفّذ
منه حاليًا ليس تعلم v3 ولا نموذج معتمد له (S-05 أعلاه).
**ليس له مستخدم محدد** — كل فاعل (إنسان، آلة، مؤسسة، دولة) يمرّ عبر العقد نفسه:
قدرة + سلطة مضيّقة + دليل. الأرقام مقاسة ومقيّدة بنطاق قياسها
(انظر `METRICS.md` و`docs/GATES.md`؛ وما لم يُقس مكتوب أنه لم يُقس،
وM0–M8 كلها No-Go).

> الحالة: **0.1.0 ما قبل الإصدار**. v1.0.0 مؤجل حتى تدقيق خارجي (انظر `docs/CONTRADICTIONS.md`
> و`OWNER_QUESTIONS.md`). الترخيص: **احتكاري، جميع الحقوق محفوظة** (قرار المالك 2026-12-26، انظر
> `LICENSE`). المستودع عام **للرؤية والاطلاع فقط**؛ الرؤية العامة لا تمنح أي
> حق استخدام أو نسخ أو توزيع (I-10).

## تشغيل سريع
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
# (pinned dependencies: requirements.txt runtime, requirements-dev.txt +coverage)
PYTHONPATH=src .venv/bin/python -m uaoxxx.cli demo
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests
bash release-check.sh
# (bash explicitly, portable either way. Correction, audit L-05: git
# DOES preserve the executable bit; the earlier claim otherwise was
# wrong. In the audited GitHub snapshot the file was 100644, so direct
# execution failed there; locally it is 100755 in the git index.
# Correction, audit ed.8 S-02: a snapshot push does NOT preserve
# file modes and resets it to 100644 -- exclude release-check.sh
# from snapshot pushes, see docs/OWNER_GITHUB_STEPS.md.)
UAOXXX_API_TOKEN=<token> PYTHONPATH=src .venv/bin/python -m uaoxxx.cli serve --port 8765
# token via environment only, never argv
# قبل أول إقلاع (genesis): عيّن مفتاح genesis admin العام
# (Ed25519 hex) الذي سيوقّع POST /api/bootstrap/genesis؛
# بدونه يُرفض genesis بـ403 (لا genesis لأول قادم ولا
# تجاوز بمتغير بيئة — N-08/N-15):
UAOXXX_GENESIS_PUBLIC_KEY_HEX=<genesis-admin-public-key-hex> \
  UAOXXX_API_TOKEN=<redacted> \
  PYTHONPATH=src .venv/bin/python -m uaoxxx.cli serve --port 8765
# واجهة عربي/إنجليزي على http://127.0.0.1:8765
```

## البنية
`src/uaoxxx/` نواة (مقولات خمس، بوابة **12 خطوة** مرقّمة 0..11 كما في
`gateway.py`: سعة/قراءة-فقط، مصادقة، مصدر سلطة، فحص replay/unknown،
حزمة سياق، inbox قدرات، سياسة، حدود تراكمية، موافقة، حجز مرة واحدة،
نية إرسال دائمة ثم تنفيذ، دليل+تدقيق+تعلّم؛ سياسة، موافقات، تفويض
مضيّق، unknown_outcome، تدقيق+مرساة، inbox، Ed25519 تحقق فقط،
IPC موقّع) +
غلاف (محوّلات، سياقات، مجالات، تعلّم، تحوّر) + تعلّم/تطوّر + CLI/API/Worker.
> حدّ صريح (L-12/L-13): SSHSIG وُصّل في R6 بموافقات التعلّم
> (`verify_sshsig` عبر `ssh-keygen -Y verify` على رسالة التعلّم،
> namespace `uaoxxx-learning`) — **بانتظار إعادة فحص مستقلة**، ولا
> يُدّعى أوسع من ذلك المسار. أما `McpAdapter` فمحوّل mock محلي يحمل
> اسم MCP ولا يطبّق بروتوكول MCP — لا ادعاء توصيل له.
الوثائق في `docs/`، البنية التحتية (تعريفات غير مختبرة) في `infra/`.

> حدّ صريح: النماذج **اقتراح/ترتيب فقط** والنواة تقرر. بعد إعادة
> قياس الدورات 4–6 (2026-12-26) لم تجتز أي حزمة بوابة الترقية
> المعلنة، ف**لا `latest` معتمد** (أُزيل محليًا بسجل موقّع) ووقت
> التشغيل قواعد بسبب "no published latest weights". أي `latest`
> مستقبلي لا يُعلن إلا باجتياز البوابة وبعد تحقق manifest
> الموقّعة وبصماتها والمفتاح المثبّت. التفاصيل:
> `docs/AUDIT_REMEDIATION.md`.

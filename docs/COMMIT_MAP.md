# ربط الالتزامات المنشورة ببنود التوجيه (N-13)

النطاق: `53ec30e..341aa48` على `audit-r7-remediation` — 29 التزامًا
منشورًا، 124 ملفًا، 19145 إضافة (قيس بـ`git diff --stat` محليًا
2026-12-28؛ الكائنات متاحة محليًا). وصف التقرير السابق العمل
بـ«ستة التزامات» كان خطأ: المنشور 29، منها 24 بالرسالة المتكررة
(حُسبت بـ`git log --format=%s 53ec30e..341aa48 | grep -c
'^Implementer directive work'` = 24: ‏22 بالرسالة نفسها حرفيًا
و`batch 0` و`batch 1`؛ صحّحها كسر مراجع مستقل 2026-12-28
بعد أن قالت 25)
«Implementer directive work…» لا يمكن ربطها ببند من الرسالة
وحدها. الربط أدناه من محتوى كل التزام (`git show --stat`
والملفات) فقط؛ ما لا يثبت محتواه بندًا واحدًا عُلّم صراحة،
و11 التزامًا شجرتها مطابقة لشجرة الأب (فارغة، أثر دفع لقطات)
غير قابلة للربط إطلاقًا. لا ربط مخترع.

| الالتزام | الرسالة | المحتوى (git show --stat) | الربط ببند التوجيه |
|---|---|---|---|
| `7810585` | Implementer directive work batch 0; kernel.lock unsigned pending owner | 1 file changed, 1 insertion(+), 1 deletion(-) | أرقام وثائق مولّدة (`.coverage-docnums.json` فقط) — لا بند توجيه محدد قابل للإثبات من المحتوى |
| `35c7382` | Implementer directive work batch 1; kernel.lock unsigned pending owner | 11 files changed, 366 insertions(+), 33 deletions(-) | وثائق حالة/تسليم + بصمة بيانات وبصمات أوزان مرشحين (مرحلة 3/D3 توثيقًا) — ربط جزئي بالمحتوى، لا بند واحد |
| `a91008f` | Implementer directive work; kernel.lock unsigned pending owner | 34 files changed, 3261 insertions(+) | S-03: عقود v3 الستة + بيانان + 24 fixture مثبّتة في `contracts/v3/` + تقرير مرحلة 3 |
| `4162542` | Implementer directive work; kernel.lock unsigned pending owner | 4 files changed, 329 insertions(+), 8 deletions(-) | وثائق بوابات/فجوات/معالجة/توقيع M0 (S-07/M0 توثيقًا) |
| `fb8ea60` | Implementer directive work; kernel.lock unsigned pending owner | 16 files changed, 442 insertions(+) | S-04/S-05/S-06 + M0: ROADMAP/TEST_PROGRAM/V3_CONFLICTS + ADR-001..012 + إضافة بطاقتين |
| `59e61a7` | Implementer directive work; kernel.lock unsigned pending owner | 1 file changed, 1000 insertions(+) | M0: مسودة مجموعة ذهبية 1000 حالة (`docs/golden/gs-v1.0-draft.jsonl`) |
| `7ab1680` | Implementer directive work; kernel.lock unsigned pending owner | 15 files changed, 2161 insertions(+), 1 deletion(-) | قياسات/سجلات مرحلتي 3-4 + `kernel.lock` + `requirements-dev.txt` + سكربتات قياس/مدقق + infra — مختلط، لا بند واحد |
| `c776ce3` | Implementer directive work; kernel.lock unsigned pending owner | 5 files changed, 574 insertions(+), 158 deletions(-) | شيفرة: api/approvals/categories/cli/client (S-01/S-02 جزئيًا بالمحتوى) — لا بند واحد قابل للإثبات |
| `a015f7e` | Implementer directive work; kernel.lock unsigned pending owner | 3 files changed, 1277 insertions(+), 95 deletions(-) | شيفرة: contracts/gateway/ipc (S-01/S-03 جزئيًا بالمحتوى) |
| `5eee4ca` | Implementer directive work; kernel.lock unsigned pending owner | 1 file changed, 654 insertions(+), 43 deletions(-) | شيفرة: kernel.py وحده (S-02 جزئيًا بالمحتوى) |
| `529acdc` | M0 golden draft; kernel.lock unsigned pending owner | 0 files (empty tree diff) | **فارغ**: الشجرة مطابقة للأب رغم رسالة «M0 golden draft» — لا محتوى يُربط |
| `14568b6` | Implementer directive work; kernel.lock unsigned pending owner | 0 files (empty tree diff) | **فارغ**: شجرة مطابقة للأب — غير قابل للربط |
| `46e4901` | Implementer directive work; kernel.lock unsigned pending owner | 0 files (empty tree diff) | **فارغ**: شجرة مطابقة للأب — غير قابل للربط |
| `1506530` | Implementer directive work; kernel.lock unsigned pending owner | 0 files (empty tree diff) | **فارغ**: شجرة مطابقة للأب — غير قابل للربط |
| `0d07a5f` | Implementer directive work; kernel.lock unsigned pending owner | 4 files changed, 565 insertions(+), 33 deletions(-) | شيفرة: kernel_lock/learning/shell/store (egress مرحلة 4 جزئيًا بالمحتوى) |
| `6f342c2` | Implementer directive work; kernel.lock unsigned pending owner | 7 files changed, 428 insertions(+), 19 deletions(-) | اختبارات تدقيق سابقة + `test_directive_stage1.py` (مرحلة 1) |
| `3a16c8a` | Implementer directive work; kernel.lock unsigned pending owner | 4 files changed, 1493 insertions(+), 1 deletion(-) | اختبارات مراحل التوجيه 2/3/4 + reaudit runtime |
| `81613dd` | Implementer directive work; kernel.lock unsigned pending owner | 3 files changed, 470 insertions(+), 12 deletions(-) | تدريب: pipeline/remediate_audit/stage3_candidates (D3 جزئيًا بالمحتوى) |
| `5d75848` | Implementer directive work; kernel.lock unsigned pending owner | 0 files (empty tree diff) | **فارغ**: شجرة مطابقة للأب — غير قابل للربط |
| `8b66aba` | Implementer directive work; kernel.lock unsigned pending owner | 0 files (empty tree diff) | **فارغ**: شجرة مطابقة للأب — غير قابل للربط |
| `ee74ede` | Implementer directive work; kernel.lock unsigned pending owner | 0 files (empty tree diff) | **فارغ**: شجرة مطابقة للأب — غير قابل للربط |
| `fa5bcc1` | Implementer directive work; kernel.lock unsigned pending owner | 0 files (empty tree diff) | **فارغ**: شجرة مطابقة للأب — غير قابل للربط |
| `2abcbee` | Implementer directive work; kernel.lock unsigned pending owner | 0 files (empty tree diff) | **فارغ**: شجرة مطابقة للأب — غير قابل للربط |
| `5ce273b` | Implementer directive work; kernel.lock unsigned pending owner | 0 files (empty tree diff) | **فارغ**: شجرة مطابقة للأب — غير قابل للربط |
| `0a11536` | Implementer directive work; kernel.lock unsigned pending owner | 0 files (empty tree diff) | **فارغ**: شجرة مطابقة للأب — غير قابل للربط |
| `919e246` | Stage3 dataset parts 1-3 of 12 + manifest (single-file push HTTP 413); kernel.lock unsigned pending owner | 7 files changed, 1624 insertions(+) | D3: أجزاء بيانات مرحلة 3 (1-3 من 12) + manifest + اختبار تجميع |
| `64518f8` | Stage3 dataset parts 4-6 of 12; kernel.lock unsigned pending owner | 3 files changed, 1500 insertions(+) | D3: أجزاء بيانات مرحلة 3 (4-6 من 12) |
| `9b456eb` | Stage3 dataset parts 7-9 of 12; kernel.lock unsigned pending owner | 3 files changed, 1500 insertions(+) | D3: أجزاء بيانات مرحلة 3 (7-9 من 12) |
| `341aa48` | Stage3 dataset parts 10-12 of 12; kernel.lock unsigned pending owner | 3 files changed, 1500 insertions(+) | D3: أجزاء بيانات مرحلة 3 (10-12 من 12) — الرأس المنشور الأحمر (N-04) |

ملاحظة: الالتزامات الفارغة الـ11 (529acdc، 14568b6، 46e4901،
1506530، 5d75848، 8b66aba، ee74ede، fa5bcc1، 2abcbee، 5ce273b،
0a11536) لا تحمل أي تغيير؛ وجودها في التاريخ المنشور حدّ موثق
لا يُخفى ولا يُعاد كتابة التاريخ لإزالته.

## تصنيف مراجع الالتزامات مقابل تاريخ `main` (X-3، توجيه المنفذ 16-ب، 2026-12-31)

بعد دمج PR #11 بـrebase صار `main` المنشور عند `9d5f56b`
وشجرته تساوي شجرة رأس الفرع قبل الدمج `25a8347`
(branch commit pre-rebase، مقابله على `main` هو
`9d5f56b` — وسم موضعي عند أول ذكر في README وSTATUS
وDELIVERY، وجدول `docs/COMMIT_MAP.md` أدناه هو المرجع الكامل). كل معرّف
التزام تذكره الوثائق المتعقَّبة (`*.md`/`*.txt`) مصنّف
في الجدول أدناه بإحدى ثلاث فئات: `ancestor-declared`
(سلف `main` معلن بدليله)، أو `counterpart-mapped`
(التزام فرع قبل rebase مقابله على `main` مذكور)، أو
`marked-outside-history` (موسوم صراحة خارج تاريخ
`main` بهذا المعرّف: التزام فرع قبل rebase، أو التزام
محلي غير منشور، أو التزام مستودع مرآة، أو معرّف لا
دليل محلي أنه سلف `main` فلا يُقرأ مرجعًا قابلًا للحل
منه). التزامات فرع PR #11 قبل rebase المسماة في
التوجيه ولا تذكرها وثائق أقدم: `e554bdd` و`3365131`
و`286c252` و`58ad5a0` و`0dc8e60` و`03e449a`
و`163b6af` — كلها موسومة في الجدول. والتزامات محلية
غير منشورة بهذه المعرّفات: `fade0e0` و`62d1dab`
و`f955861` و`583ed69` والتزاما X-2/X-3 المحليان `828a8b4` و`5c546d6`
على فرع `post-merge-x2x3` — موسومة كذلك.

**حدّ مفصح بحجمه:** لا وصول محليًا لتاريخ `main`
المنشور الكامل: لا remote ولا مرجع `origin/main`
محليًا، وكائنات `9d5f56b` و`9497901` و`411b8c9`
غائبة محليًا — مع أن كائن `f315714` موجود محليًا
(سلف `remotes/published/audit-r7-remediation` لا سلف
HEAD)، فوجوده لا يتيح تحقق `merge-base` حيًّا مقابل
`main` المنشور لغياب هدف المقارنة. فالتصنيف قائمة
معلنة بالمقابلات والأوسمة
وأدلتها، لا تحقق `merge-base` حيًّا، ولا يُدّعى تحقق
حي. الحكم الفاصل هو تشغيل المدقق
`git merge-base --is-ancestor <sha> origin/main` لكل
معرّف على المنشور: كل معرّف يفشل فيه يجب أن يجده
موسومًا في الجدول دون بحث، وكل صف
`ancestor-declared` يجب أن ينجح فيه أو يُصحَّح الصف.
فحص آلي محلي (`scripts/check_commit_references.py`)
يعدد معرّفات الالتزامات المستخرجة باتفاقه المعلن في
الوثائق ويصنفها مقابل هذا الجدول: غير المصنّف فشل،
والصف البالي فشل، ووثيقة تذكر معرّفًا غير سلف دون
إشارة إلى هذا الجدول فشل. ادعاء الاكتمال بحجم ما
يثبته الفاحص بالضبط لا أكبر: كل معرّف مستخرج باتفاق
الاستخراج المعلن (hex ‏7–8 أو 40، بما فيه كلي
الأرقام 7–8 مثل `9039909` و`9497901` وكبير الأحرف
كله، و9–39 بكلمة التزام قريبة) له صف واحد، وكل رمز
كلي الأرقام 7–8 في الشجرة إما صف أو غير-التزام معلن
بالاسم في الفاحص (`31536000` حدّ ttl في
`docs/V3_CONFLICTS.md`؛ ونصفا بصمة 16-hex المعلنان
في الفاحص). صيغة خارج الاتفاق (6 أحرف، مختلطة
الحالة، 9–39 بلا كلمة التزام قريبة وغير معلنة) تهرب
الاستخراج — حدّ معلن لا إثبات غياب. كسر مراجع 16-ب
قاس 8 معرّفات كلية الأرقام حقيقية غير مصنفة والفاحص
أخضر قبل هذا التوسيع؛ صُنفت كلها في الجدول. وإعادة
فحص المراجع الختامي 16-ب قاست أن استبعاد السياق
(بصمة/blob/تشغيل) كان يخفي معرّفًا معه كلمة التزام
صريحة ملاصقة؛ صار الالتصاق الصريح بكلمة التزام
ينقض استبعاد السياق فيُستخرج المعرّف ويُصنَّف،
وبقيت استبعادات البصمات والـblob والتشغيلات
الحقيقية في الشجرة كما هي (الفاحص على الشجرة بعد
التوسيع rc=0 بلا معرّف جديد ملتقط).

**تصحيح جولة 17 (Y-1، R17-01/R17-02):** مصدر هذا
التصحيح قياس المدقق المعلن بـ`merge-base` على `main`
المنشور عند `9d5f56b` (160 صفًا صحيحة وصفّان خاطئان
من 162)، لا `merge-base` حيًّا محليًّا — لا مرجع
`origin/main` ولا كائنات `9d5f56b`/`9497901`/`411b8c9`
محليًا فلا تحقق حي ممكن محليًا رغم وجود كائن
`f315714` محليًا، ولا يُدّعى قياس محلي. `9497901`
التزام فرع PR #4 وليس سلفًا لـ`main`، ومقابله على
`main` بالرسالة نفسها هو `f315714`، فصار
`counterpart-mapped` بعد أن كان مصنّفًا خطأ
`ancestor-declared`؛ و`411b8c9` سلف `main` بقياس
المدقق فصار `ancestor-declared` بعد أن كان موسومًا
خطأ خارج تاريخ `main`؛ و`f315714` نفسه سلف `main`
بقياس المدقق فله صف `ancestor-declared` في الجدول.
الأعداد بعد التصحيح: `ancestor-declared=22` و
`counterpart-mapped=2` و`marked-outside-history=139`
و`mentioned=163` و`rows=163` (كانت 21/1/140/162 عند
رأس PR #12 المنشور). الفاحص
`scripts/check_commit_references.py` يثبّت الصفوف
الثلاثة بقيم قياس المدقق (`AUDITOR_CORRECTIONS`)
فعودة التصنيف الخاطئ تفشل محليًّا؛ تثبيت القيم
المقاسة لا يحوّل الفاحص إلى تحقق `merge-base` حي،
وقياس المدقق على المنشور يبقى الحكم لكل صف. حدّ
تثبيت السبب بحجمه: عبارات حاسمة مطلوبة وممنوعة
مسماة ونفي بتصدير «ليس» للعبارة المطلوبة يُرفض،
لكن جملة مناقضة بصياغة أخرى تهرب شبكة العبارات،
وقراءة المدقق للسبب هي الحكم.

**إعلان Y-2 (الخيار 2، جولة 17):** CI الأخضر لا يتحقق من صحة
صفوف جدول تصنيف الالتزامات في `docs/COMMIT_MAP.md`؛ اختبار
المقارنة بتاريخ git
‏(`test_local_objects_match_declared_chain`) يتخطى نفسه في
نسخة CI السطحية (`skipped=2` في CI كما قاس المدقق على رأس PR
#12 المنشور، تشغيل 52893819211)، فلا يقيس CI أي صف مقابل تاريخ
`main`. التحقق من صحة الصفوف هو قياس المدقق وحده بـ`git
merge-base --is-ancestor` على `main` المنشور؛ نجاح الاختبارات
في CI لا يُقرأ تحققًا من التصنيف.

حدّ حارس الإعلان بحجمه: يجرّد إخفاءات مسماة (تعليق
HTML، عنصر hidden أو display:none أو
visibility:hidden، عنوان تعريف رابط، details مطوي
بلا open) ويرفض صيغ نقض مسماة؛ حضور العبارات خارج
إخفاءات مسماة لا ضمان ظهور دلالي، ونقض أو إخفاء
بصياغة أخرى يهرب، وقراءة المدقق هي الحكم.

<!-- commit-references:start -->

| المعرّف | الفئة | المقابل/الوسم | الدليل/السبب |
|---|---|---|---|
| `1506530` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation في جدول N-13 أعلاه (كلي الأرقام؛ كائن محلي سلف `341aa48` لا سلف السلسلة المعلنة `62d7c44`) |
| `2646818` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي كلي الأرقام في سلسلة المنفّذ المحلية (سلف `fade0e0` محليًا)؛ غير منشور على main بهذا المعرّف |
| `2663789` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي كلي الأرقام V-6 في سلسلة المنفّذ المحلية (سلف `fade0e0` محليًا)؛ غير منشور على main بهذا المعرّف |
| `36534bb` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي X-2/U-3 إصلاح كسر مراجع 16-ب في شجرة المنفّذ بهذا المعرّف؛ غير منشور على main بهذا المعرّف |
| `4162542` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation في جدول N-13 أعلاه (كلي الأرقام؛ كائن محلي سلف `341aa48` لا سلف السلسلة المعلنة `62d7c44`) |
| `5412117` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي كلي الأرقام U-3 في سلسلة المنفّذ المحلية (سلف `fade0e0` محليًا)؛ غير منشور على main بهذا المعرّف |
| `5f908e5` | ancestor-declared | سلف main معلن | ذُكر في الوثائق رأسًا لـmain عند تدقيق 2026-12-26 |
| `62d7c44` | ancestor-declared | سلف main معلن | ذُكر في الوثائق رأسًا لـmain عند تدقيق R7 في 2026-12-27 |
| `6b73db7` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي X-3 إصلاح كسور مراجع 16-ب في شجرة المنفّذ بهذا المعرّف؛ غير منشور على main بهذا المعرّف |
| `6e70fae` | ancestor-declared | سلف main معلن | ذُكر في الوثائق main المنشور عند إعادة تدقيق 2026-12-26 |
| `7810585` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation batch 0 في جدول N-13 أعلاه (كلي الأرقام؛ كائن محلي سلف `341aa48` لا سلف السلسلة المعلنة `62d7c44`) |
| `9039909` | ancestor-declared | سلف main معلن | كائن محلي كلي الأرقام موجود وسلف للسلسلة المعلنة `62d7c44` محليًا (`git merge-base --is-ancestor 9039909 62d7c44` ناجح محليًا)؛ ذُكر رأسًا منشورًا عند إعادة التدقيق الرابعة 2026-12-26 |
| `9497901` | counterpart-mapped | `f315714` | كلي الأرقام؛ التزام فرع PR #4 خارج تاريخ main بهذا المعرّف وليس سلفًا لـmain بقياس المدقق بـmerge-base على main المنشور (جولة 17، R17-01)؛ مقابله على main بالرسالة نفسها `f315714`؛ ذُكر في الوثائق رأسًا أُعيد تدقيقه (R-01..R-03) ورسالة الالتزام المحلي `aff0b61` في سلسلة `62d7c44` تسميه «Reaudit 9497901»؛ كائنه وكائنات 9d5f56b/411b8c9 ومرجع origin/main غائبة محليًا فلا تحقق merge-base حي محلي له، ومصدر التصحيح قياس المدقق المعلن على المنشور لا قياس محلي |
| `99dc340` | ancestor-declared | سلف main معلن | رأس main بعد دمج PR #5 في 2026-12-28 كما تذكر الوثائق |
| `9d5f56b` | ancestor-declared | سلف main معلن | رأس main المنشور بعد دمج PR #11 بـrebase في 2026-12-31 (توجيه 16-ب، بقراءة المدقق) |
| `e8ca4a0` | ancestor-declared | سلف main معلن | رأس main المنشور قبل دمج PR #11 (توجيه 16-ب)؛ علاقته المباشرة بالرأس الحالي غير مدّعاة (كائنه ومرجع origin/main غائبان محليًا) |
| `25a8347` | counterpart-mapped | `9d5f56b` | branch commit pre-rebase خارج تاريخ main بهذا المعرّف؛ رأس فرع PR #11 قبل rebase؛ شجرة main عند 9d5f56b تساوي شجرته (توجيه 16-ب) |
| `03e449a` | marked-outside-history | branch commit pre-rebase — خارج تاريخ main | التزام فرع PR #11 قبل rebase؛ مقابله الفردي على main غير معلن محليًا |
| `0901a26` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `0a11536` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `0d07a5f` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `0dc8e60` | marked-outside-history | branch commit pre-rebase — خارج تاريخ main | التزام فرع PR #11 قبل rebase؛ مقابله الفردي على main غير معلن محليًا |
| `0dd7354` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `0e95fae` | marked-outside-history | branch commit pre-rebase — خارج تاريخ main | التزام فرع PR #10 قبل rebase إلى e8ca4a0؛ مقابله الفردي على main غير معلن محليًا |
| `14568b6` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `14b3252` | ancestor-declared | سلف main معلن | كائن محلي موجود وسلف للسلسلة المعلنة `62d7c44` محليًا (`git merge-base --is-ancestor 14b3252 62d7c44` ناجح محليًا؛ صحّح كسر مراجع 16-ب وسمًا كاذبًا خارج التاريخ) |
| `14e5da0` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `15af0ad` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `163b6af` | marked-outside-history | branch commit pre-rebase — خارج تاريخ main | التزام فرع PR #11 قبل rebase؛ مقابله الفردي على main غير معلن محليًا |
| `17a2c28` | marked-outside-history | خارج تاريخ main المضمون | ذُكر أبًا لالتزام منشور غير موجود محليًا ككائن؛ لا دليل محلي أنه سلف main |
| `18e1a05` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `194b7c3` | ancestor-declared | سلف main معلن | كائن محلي موجود وسلف للسلسلة المعلنة `62d7c44` محليًا (`git merge-base --is-ancestor 194b7c3 62d7c44` ناجح محليًا؛ صحّح كسر مراجع 16-ب وسمًا كاذبًا خارج التاريخ) |
| `1bc00ae` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `23384a6` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `2368c6a` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `282b048` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `286c252` | marked-outside-history | branch commit pre-rebase — خارج تاريخ main | التزام فرع PR #11 قبل rebase؛ مقابله الفردي على main غير معلن محليًا |
| `2a07622` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `2abcbee` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `2e51e09` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `2e95bb6` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `32e6d79` | ancestor-declared | سلف main معلن | كائن محلي موجود وسلف للسلسلة المعلنة `62d7c44` محليًا (`git merge-base --is-ancestor 32e6d79 62d7c44` ناجح محليًا؛ صحّح كسر مراجع 16-ب وسمًا كاذبًا خارج التاريخ) |
| `3365131` | marked-outside-history | branch commit pre-rebase — خارج تاريخ main | التزام فرع PR #11 قبل rebase؛ مقابله الفردي على main غير معلن محليًا |
| `341aa48` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `346edda` | ancestor-declared | سلف main معلن | كائن محلي موجود وسلف للسلسلة المعلنة `62d7c44` محليًا (`git merge-base --is-ancestor 346edda 62d7c44` ناجح محليًا؛ صحّح كسر مراجع 16-ب وسمًا كاذبًا خارج التاريخ) |
| `35c7382` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `398331d` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `3a16c8a` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `3b056fd` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `411b8c9` | ancestor-declared | سلف main معلن | سلف main بقياس المدقق بـmerge-base على main المنشور (جولة 17، R17-02)؛ كان موسومًا خطأ خارج تاريخ main؛ كائنه وكائن 9d5f56b ومرجع origin/main غائبة محليًا فلا merge-base حي محلي ممكن، ومصدر التصحيح قياس المدقق المعلن على المنشور؛ ذُكر في الوثائق أن الـworkflow مدفوع باسم ci منذ هذا الالتزام |
| `4145bd9` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `415439e` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `41b9f86` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `46e4901` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `489ac8f` | marked-outside-history | mirror-repo commit — خارج تاريخ main | رأس مرآة uao-doc عند قياس تدقيق __35 في 2026-12-30؛ التزام مستودع مرآة لا مستودع uao |
| `49769d3` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `4a743be` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `4e97c63` | marked-outside-history | branch commit pre-rebase — خارج تاريخ main | التزام فرع PR #11 قبل rebase؛ مقابله الفردي على main غير معلن محليًا |
| `4f0eeaa` | marked-outside-history | branch commit pre-rebase — خارج تاريخ main | التزام فرع PR #11 قبل rebase؛ مقابله الفردي على main غير معلن محليًا |
| `51ffc06` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `5276d5d` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `529acdc` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `53ad599` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `53ec30e` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `5751f28` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `57886c3` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `583ed69` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `58ad5a0` | marked-outside-history | branch commit pre-rebase — خارج تاريخ main | التزام فرع PR #11 قبل rebase؛ مقابله الفردي على main غير معلن محليًا |
| `59e61a7` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `5b60142` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `5bbb21f` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `5bc70e3` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `5ce273b` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `5d75848` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `5ed7d6c` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `5eee4ca` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `62d1dab` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `64518f8` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `66b673d` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `6cde8a7` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `6d55bc9` | ancestor-declared | سلف main معلن | كائن محلي موجود وسلف للسلسلة المعلنة `62d7c44` محليًا (`git merge-base --is-ancestor 6d55bc9 62d7c44` ناجح محليًا؛ صحّح كسر مراجع 16-ب وسمًا كاذبًا خارج التاريخ) |
| `6f342c2` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `73fb1ab` | marked-outside-history | خارج تاريخ main المضمون | غير موجود في أي فرع منشور (M-01)؛ لا يُقرأ مرجعًا قابلًا للحل |
| `749ac71` | ancestor-declared | سلف main معلن | كائن محلي موجود وسلف للسلسلة المعلنة `62d7c44` محليًا (`git merge-base --is-ancestor 749ac71 62d7c44` ناجح محليًا؛ صحّح كسر مراجع 16-ب وسمًا كاذبًا خارج التاريخ) |
| `766589e` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `7ab1680` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `7b96a9c` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `7c576a6` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `7d11866` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `7d4afe6` | ancestor-declared | سلف main معلن | كائن محلي موجود وسلف للسلسلة المعلنة `62d7c44` محليًا (`git merge-base --is-ancestor 7d4afe6 62d7c44` ناجح محليًا؛ صحّح كسر مراجع 16-ب وسمًا كاذبًا خارج التاريخ) |
| `7d520aa` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `7da7af9` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `7ee3cbf` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `81613dd` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `828a8b4` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `84277ab` | ancestor-declared | سلف main معلن | كائن محلي موجود وسلف للسلسلة المعلنة `62d7c44` محليًا (`git merge-base --is-ancestor 84277ab 62d7c44` ناجح محليًا؛ صحّح كسر مراجع 16-ب وسمًا كاذبًا خارج التاريخ) |
| `854b996` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `87415cd` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `8b66aba` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `8c88d46` | ancestor-declared | سلف main معلن | كائن محلي موجود وسلف للسلسلة المعلنة `62d7c44` محليًا (`git merge-base --is-ancestor 8c88d46 62d7c44` ناجح محليًا؛ صحّح كسر مراجع 16-ب وسمًا كاذبًا خارج التاريخ) |
| `8da94f4` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `919e246` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `92debb9` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `99b9c4c` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `9a4300b` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `9a5c23a` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `9b456eb` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `9c39b9d` | ancestor-declared | سلف main معلن | كائن محلي موجود وسلف للسلسلة المعلنة `62d7c44` محليًا (`git merge-base --is-ancestor 9c39b9d 62d7c44` ناجح محليًا؛ صحّح كسر مراجع 16-ب وسمًا كاذبًا خارج التاريخ) |
| `9d21a0b` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `a015f7e` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `a1c2088` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `a45f2f5` | marked-outside-history | branch commit pre-rebase — خارج تاريخ main | التزام فرع PR #11 قبل rebase؛ مقابله الفردي على main غير معلن محليًا |
| `a467755` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `a6c6e16` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `a91008f` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `a973677` | ancestor-declared | سلف main معلن | كائن محلي موجود وسلف للسلسلة المعلنة `62d7c44` محليًا (`git merge-base --is-ancestor a973677 62d7c44` ناجح محليًا؛ صحّح كسر مراجع 16-ب وسمًا كاذبًا خارج التاريخ) |
| `abafe7f` | ancestor-declared | سلف main معلن | كائن محلي موجود وسلف للسلسلة المعلنة `62d7c44` محليًا (`git merge-base --is-ancestor abafe7f 62d7c44` ناجح محليًا؛ صحّح كسر مراجع 16-ب وسمًا كاذبًا خارج التاريخ) |
| `adeef4e` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `b07fba0` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `b88c147` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي X-2/X-3 إصلاح إعادة فحص المراجع الختامي 16-ب في شجرة المنفّذ بهذا المعرّف؛ غير منشور على main بهذا المعرّف |
| `b854b93` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `ba22696` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `bdcb4e6` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `bee9074` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `bf0befc` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `bf75dc7` | ancestor-declared | سلف main معلن | كائن محلي موجود وسلف للسلسلة المعلنة `62d7c44` محليًا (`git merge-base --is-ancestor bf75dc7 62d7c44` ناجح محليًا؛ صحّح كسر مراجع 16-ب وسمًا كاذبًا خارج التاريخ) |
| `c04a5b7` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `c334d21` | marked-outside-history | mirror-repo commit — خارج تاريخ main | رأس مرآة uao-map عند قياس تدقيق __35 في 2026-12-30؛ التزام مستودع مرآة لا مستودع uao |
| `c36dd22` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `c4e8b86` | marked-outside-history | خارج تاريخ main المضمون | رأس منشور سابق ذُكر غير موجود محليًا ككائن؛ لا دليل محلي أنه سلف main |
| `c776ce3` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `cacdc7a` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `cbc5e9b` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `cbde0f6` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `cd8ad34` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `d2dfa11` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `d4dc0dd` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `d634c22` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `d9e074f` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `e4080e5` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `e4ac68d` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `e554bdd` | marked-outside-history | branch commit pre-rebase — خارج تاريخ main | التزام فرع PR #11 قبل rebase؛ مقابله الفردي على main غير معلن محليًا |
| `ebcf2c8` | marked-outside-history | branch commit pre-rebase — خارج تاريخ main | التزام فرع PR #11 قبل rebase؛ مقابله الفردي على main غير معلن محليًا |
| `ec23b66` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `ee74ede` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `f03cd3e` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي X-2 إصلاح كسور مراجع 16-ب في شجرة المنفّذ بهذا المعرّف؛ غير منشور على main بهذا المعرّف |
| `f1cbb87` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `f315714` | ancestor-declared | سلف main معلن | سلف main بقياس المدقق بـmerge-base على main المنشور (جولة 17، R17-01)؛ مقابله على main بالرسالة نفسها لالتزام فرع PR #4 ‏`9497901`؛ كائنه موجود محليًا وسلف remotes/published/audit-r7-remediation لا سلف HEAD، لكن مرجع origin/main وكائن 9d5f56b غائبان محليًا فلا تحقق merge-base حي ممكن محليًا رغم وجود كائنه، ومصدر التصنيف قياس المدقق المعلن على المنشور لا قياس محلي |
| `f5d5ff7` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `f6360f2` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `f955861` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `fa56649` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `fa5bcc1` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `fab865c` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `fade0e0` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `fb88e8c` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `fb8ea60` | marked-outside-history | branch commit — خارج تاريخ main | التزام فرع audit-r7-remediation المنشور على الفرع (نطاق COMMIT_MAP أعلاه وحقبة PR #5)؛ ليس سلفًا معلنًا لـmain |
| `fc28728` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
| `fc4f1a8` | marked-outside-history | branch commit pre-rebase — خارج تاريخ main | التزام فرع PR #11 قبل rebase؛ مقابله الفردي على main غير معلن محليًا |
| `fc6baca` | marked-outside-history | branch commit pre-rebase — خارج تاريخ main | التزام فرع PR #10 قبل rebase إلى e8ca4a0؛ مقابله الفردي على main غير معلن محليًا |
| `fddb35c` | marked-outside-history | خارج تاريخ main المضمون | لا دليل محلي أنه سلف main المنشور؛ موسوم فلا يُقرأ مرجعًا قابلًا للحل من main، وmerge-base على المنشور هو الحكم |
| `ffc271b` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |

| `5c546d6` | marked-outside-history | local-unpublished — خارج تاريخ main | التزام محلي في شجرة المنفّذ بهذا المعرّف (جولات محلية قبل rebase)؛ غير منشور على main بهذا المعرّف |
<!-- commit-references:end -->

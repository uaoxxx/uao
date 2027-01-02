# خطة فصل المستودعات (تحليل فقط — لا حذف، لا لمس src/)

عولج محليًا، بانتظار تحقق مستقل وبوابة مالك. هذه خطة وجرد،
**ليست تنفيذ فصل**: لم يُحذف ملف، ولم يُلمس `src/`، ولم يُدفع
شيء إلى `uao-doc`/`uao-map`.

## تحديث ما بعد الدمج (2026-12-31، توجيه المنفذ 16-ب X-2)

دُمج PR #11 بـrebase فصار `main` المنشور عند `9d5f56b`
(شجرته تساوي شجرة رأس الفرع قبل الدمج `25a8347` —
branch commit pre-rebase، مقابله على `main` هو
`9d5f56b`) وتشغيل push عليه 52876670307 مكتمل أخضر
بقراءة المدقق. عبارات «`main` المنشور عند `e8ca4a0`»
أدناه لقطات تاريخية قبل الدمج. الفصل نفسه لم يكتمل
(SP-01): لم يُحذف ملف من `uao` والمرآتان متأخرتان؛
الانحراف المعلن 12/6 قيس مقابل `e8ca4a0` في 2026-12-30
(تدقيق __35) ولم يُقس مقابل `9d5f56b` بعد — القياس بعد
دفع المالك إلى المرآتين هو X-4 (`capture`/`measure`
مقابل `main` المعلن وقتها). تصنيف معرّفات الالتزامات
في الوثائق مقابل تاريخ `main` في `docs/COMMIT_MAP.md`.

## تحديث تدقيق __31 (2026-12-29، يتجاوز عبارات الحاضر أدناه)

المرحلتان 0 و1 من التوجيه نُفذتا ودُمجتا: PR #10 دُمج في
`main`، فكان `main` المنشور عندئذٍ (2026-12-29) عند
`e8ca4a0` (rebase)، وCI على رأس الفرع قبل
الدمج `fc6baca` أخضر (تشغيل 52571788869) وعلى `main` أخضر
(52573401761) — ملحقا 10 و11 من التدقيق وسياق المالك، لا
قياس من هذه الشجرة المحلية. الجرد `--verify` يعطي
`0 mismatches` محليًا عند توليده. عبارات «بوابة مالك لم
تُستوفَ» و«لا دفع ولا دمج» أدناه لقطات ما قبل الدمج.
الفصل نفسه لم يكتمل (SP-01): لم يُحذف ملف من `uao`،
والمرآتان `uao-doc`/`uao-map` متأخرتان عن الشجرة الحالية
(SP-02: ‏18 ملفًا مختلفًا عند لقطة التدقيق — 12 في
`uao-doc` و6 في `uao-map` — لا 15؛ الرقم 15 كان اختلافات
`--verify` بين الجرد والشجرة، وهو قياس آخر، DP-01).
وجهة `docs/GAPS.md` هي `uao-map` في هذه الخطة وفي الجرد
(30/21/1)؛ جدول مرآة `uao-map` نفسه ما زال متناقضًا معها
حتى تُزامن المرآتان بقرار/دفع مالك (SP-04). إشارات `src/`
إلى الوثائق 19 إشارة إلى 6 وثائق، 18 منها تعليقات/docstrings
وواحدة نص رسالة خطأ؛ لا شيء يفتح ملفًا، فالفصل وحده لا
يلمس `src/` ولا يُبطل توقيع `kernel.lock` (DP-02).
مصالحة عدّي القرّاء (R-03، محدثة في جولة كسور المراجع):
‏36 ملفًا من المنقولة الـ51 يكسر حذفها اختبارًا (حصر
المرحلة 1) مقابل 40 من الـ51 بقارئ/ذاكر في الجرد (و41 من
صفوف الجرد الـ52 كلها، إذ `README.md` الباقي له قرّاء)؛
الفرق أربعة ملفات لها ذاكر بلا اختبار منكسر:
`MILESTONES.md` و`docs/M0_PACKAGE.md` (ذكر في سكربت الجرد)
و`docs/measurements/stage3-measurements.json` (سكربت قياس
يكتب فيه) و`training/README.md` (ذكر في اختبار الجرد نفسه
`tests/test_repo_split_inventory.py` منذ DP-03، لا قراءة
تنكسر بحذفه). الرقم القديم «39/الفرق ثلاثة» كان قبل ظهور
هذا الرابع. منذ DP-03 يطوي الجرد التركيب الحرفي (الصريح
والضمني `"docs/" "GATES.md"`) وقوالب f-string ذات الجذع
الحرفي، فظهر قرّاء كانوا مخفيين عمدًا (اختبارات ed11)
وقارئ ADR عبر السلسلة المركبة؛ قالب f-string بجذع متغير
كامل (`f"docs/{name}.md"`) لا يُحسب قارئًا لأي ملف بعينه
(حدّ مفصح في سكربت الجرد). CI المستودعين الخاصين
(SP-06) جاهز للصق المالك في `docs/repo-split-ci/`؛ حماية
فروع الخاصين غير متاحة على الخطة المجانية (قرار مالك:
ترقية/علنية/قبول بلا حماية). **دورة حياة العُدّة (تدقيق
__32 P11-04):** عُدّة انتقالية لا كود تشغيلي في `uao`؛
تُحذف من `uao` فور لصق المالك لها في المستودعين الخاصين
وتفعيل CI فيهما، وملفاتها الثلاثة واختبارها على قائمة
الحذف المغلقة في قسم «الحذف» أدناه.

## تحديث توجيه المنفذ 12 (S-1..S-5، 2026-12-30، محلي بلا دفع)

الفصل ما زال غير منفَّذ (SP-01) و`uao` المصدر الوحيد المعتمد؛ لم
يُحذف ملف ولم يُدفع شيء إلى المرآتين في هذه الجولة. عدّة انتقالية
جاهزة لدفع/لصق المالك في `docs/mirror-kits/` (README لكل مرآة يعلن
في أول سطوره الفصل غير المنفَّذ والانحراف بأسمائه وغياب CI/الحماية
وسببه، وقائمة مزامنة مقترحة، وبطاقتا HF لـS-8)؛ تُحذف العدّة كلها
من `uao` فور دفع المالك محتوياتها (أو قراره المكتوب بعدم الدفع)،
في أول PR وثائق تالٍ.

الخطة مقابل المرآتين (S-3، SP-07/SP-08): جدول الجرد أدناه 52 صفًّا
(30 إلى `uao-doc` و21 إلى `uao-map` وREADME يبقى)، والمرآتان
تحويان فعليًّا 38 و21 ملف `project/` بحسب تدقيق __35. ملفان في
الخطة غائبان عن المرآتين: `training/README.md` (وجهته `uao-doc`)
و`docs/M0_PACKAGE.md` (وجهته `uao-map`). وعشرة ملفات في المرآتين
خارج الجدول: `README.md` و`artifacts/hf/model/README.md`
و`artifacts/hf/dataset/README.md`
و`artifacts/stage3/stage3_dataset_parts/README.md` وخمسة سجلات
`docs/measurements/*.log` (في `uao-doc` بحسب إعادة البناء) و
`docs/golden/gs-v1.0-draft.jsonl` (في `uao-map`). القائمة المعلنة
بمصدرها وتاريخها وحدود إعادة بنائها في
`scripts/mirror_reference.json` (بيانات مرجعية من تدقيق __35،
**ليست قياسًا حيًّا للمرآتين**؛ تُستبدل بلقطة `git ls-tree HEAD` حية
عند مزامنة المالك)، ويقارنها بالجدول
`python scripts/repo_split_inventory.py --verify-mirrors`.
حسم U-2 (توجيه المنفذ 13، R13-04، محلي بلا دفع): المخالفات
الـ12 (2 غائب + 10 خارج الخطة) كلها مقررة كتابيًا في القائمة
الآلية أدناه، كلٌّ بسببها: ما يحتاج تغييرًا في مرآة صيغ طلبًا
صريحًا للمالك (`owner-request`، لا قرارًا منفذًا ولا دفعًا من
المنفذ)، وما حُسم بتصحيح الخطة نفسها وُسم `plan-correction`.
يخرج الأمر بـ0 ويسرد المقررة فقط ما دامت القائمة تطابق
المخالفات بالضبط؛ مخالفة جديدة غير مقررة، أو مدخل مقرر صار
قديمًا بعد زوال مخالفته، أو مكرر/مشوه، يحمّر الأمر بـexit 1
(اختبار طفرة في `tests/test_directive13.py`). هذا حسم توثيقي
للمقارنة بالمرجع المعلن، لا مزامنة حية ولا قياس للمرآتين:
المرآتان لم تتغيرا، وطلبات المالك أدناه بوابته عند المزامنة.
الجرد `--verify` وحده يقارن الجدول بشجرة `uao` فقط ولا يشهد
للمرآتين.
حدّ الأداة مفصح بحجمه (كسر مراجع جولة 13): الأداة تطابق نص
القرار (سلسلة المخالفة حرفيًا والصنف وسبب غير تافه الطول) لا
معناه؛ مدخل سليم الصيغة بسبب خاطئ أو فارغ المضمون يعفي
مخالفته المسماة، والحكم على الأسباب قراءة المدقق/المالك لا
هذا الفحص. قرار داخل كتلة مسيجة أو تعليق HTML مرفوض
ويحمّر، فلا يعفي مثال مقتبس شيئًا؛ تتبع السياج بقواعد
Markdown (حرف السياج وطوله، والإغلاق بنفس الحرف وبطول
لا يقل عن الفتح وبلا نص معلومات).

المخالفات المقررة (U-2؛ الصيغة آلية تقرأها الأداة حرفيًا):

- decided-mirror-discrepancy: uao-doc: planned but absent: training/README.md | owner-request | يُطلب من المالك إضافة الملف إلى uao-doc عند المزامنة؛ وجهته في جدول الجرد uao-doc ولم يكن في نسخة المرآة الأولى، والمنفذ لا يدفع إلى المرآة
- decided-mirror-discrepancy: uao-map: planned but absent: docs/M0_PACKAGE.md | owner-request | يُطلب من المالك إضافة الملف إلى uao-map عند المزامنة؛ وجهته في جدول الجرد uao-map ولم يكن في نسخة المرآة الأولى، والمنفذ لا يدفع إلى المرآة
- decided-mirror-discrepancy: uao-doc: present but unplanned: README.md | plan-correction | واجهة المرآة نفسها لا ملف منقول من uao؛ صف README.md في الجرد يبقى في uao مختصرًا، ونسخة المرآة تُستبدل بعدّة S-1 في docs/mirror-kits عند دفع المالك، فلا صف جرد لها
- decided-mirror-discrepancy: uao-doc: present but unplanned: artifacts/hf/model/README.md | owner-request | artifacts تبقى في uao بحسب قسم الهدف أدناه؛ يُطلب من المالك إزالة هذه النسخة من uao-doc عند المزامنة
- decided-mirror-discrepancy: uao-doc: present but unplanned: artifacts/hf/dataset/README.md | owner-request | artifacts تبقى في uao بحسب قسم الهدف أدناه؛ يُطلب من المالك إزالة هذه النسخة من uao-doc عند المزامنة
- decided-mirror-discrepancy: uao-doc: present but unplanned: artifacts/stage3/stage3_dataset_parts/README.md | owner-request | artifacts تبقى في uao بحسب قسم الهدف أدناه؛ يُطلب من المالك إزالة هذه النسخة من uao-doc عند المزامنة
- decided-mirror-discrepancy: uao-doc: present but unplanned: docs/measurements/release-check.log | owner-request | سجل قياس مولّد لا وثيقة منقولة؛ المخطط في الجرد ملفا measurements JSON فقط، ويُطلب من المالك إزالة السجل من uao-doc عند المزامنة
- decided-mirror-discrepancy: uao-doc: present but unplanned: docs/measurements/stage3-suite.log | owner-request | سجل قياس مولّد لا وثيقة منقولة؛ المخطط في الجرد ملفا measurements JSON فقط، ويُطلب من المالك إزالة السجل من uao-doc عند المزامنة
- decided-mirror-discrepancy: uao-doc: present but unplanned: docs/measurements/stage4-release-check.log | owner-request | سجل قياس مولّد لا وثيقة منقولة؛ المخطط في الجرد ملفا measurements JSON فقط، ويُطلب من المالك إزالة السجل من uao-doc عند المزامنة
- decided-mirror-discrepancy: uao-doc: present but unplanned: docs/measurements/stage4-suite.log | owner-request | سجل قياس مولّد لا وثيقة منقولة؛ المخطط في الجرد ملفا measurements JSON فقط، ويُطلب من المالك إزالة السجل من uao-doc عند المزامنة
- decided-mirror-discrepancy: uao-doc: present but unplanned: docs/measurements/verify-roadmap.log | owner-request | سجل قياس مولّد لا وثيقة منقولة؛ المخطط في الجرد ملفا measurements JSON فقط، ويُطلب من المالك إزالة السجل من uao-doc عند المزامنة
- decided-mirror-discrepancy: uao-map: present but unplanned: docs/golden/gs-v1.0-draft.jsonl | plan-correction | رفيق بيانات البيان المخطط docs/golden/gs-v1.0-draft.manifest.json في uao-map وبصمة sha256 للملف مسجلة في البيان نفسه؛ ليس صف جرد وثائق، وبقاؤه في المرآة مقصود ولا إجراء مالك له

## توجيه المالك الحاكم (المرحلة 0، 2026-12-29)

- التوجيه: «ثلاثة مستودعات تعمل كمستودع منطقي واحد، و`uao`
  للكود التشغيلي فقط»، من مالك المشروع وصاغه المدقّق بطلبه،
  بتاريخ 2026-12-29، ووصل ملفًا مرفوعًا
  (`uao_____________________1.md`).
- بصمته sha256:
  `6da02f8ac00d7bc7ab6d1d279e1497d1e594e4e192906ecde6d55e51435d3cc7`
- هذا التوجيه يلغي كل ما يخالفه في هذه الخطة (منها نقل
  الحرّاس إلى CI الوجهتين في قسم «فك الارتباط» أدناه، وقرار
  المالك المعلّق في آخرها): الاختبارات الحارسة تبقى في `uao`
  وتقرأ الوثائق من وحدتين فرعيتين مثبّتتين، و`docs/GAPS.md`
  إلى `uao-map` (30 ملفًا إلى `uao-doc` و21 إلى `uao-map`
  و`README.md` يبقى مختصرًا).
- حالة المرحلة 0: سبب احمرار الجرد (15 مخالفة عند المنشور
  `e4080e5` حسب التوجيه؛ 16 محليًا بإضافة ملف غير متعقَّب)
  أُصلح محليًا بإعادة توليد الجدول أدناه عند الشجرة المحلية
  المبنية على `92debb9` وبقصر الجرد على الملفات المتعقَّبة.
  **خضرة CI على الرأس المنشور وقرار دمج الفرع بوابة مالك لم
  تُستوفَ بعد** — لا دفع ولا دمج من المنفّذ.

## الهدف وما يبقى في uao

يبقى: `src/`، `tests/`، `training/` (شيفرة)، `scripts/`،
`.github/`، `contracts/`، `artifacts/`، `kernel.lock`(+sig)،
`pyproject.toml`، `requirements*.txt`، `release-check.sh`،
`.coverage-docnums.json`، `Dockerfile`،
`infra/containers/Dockerfile`، `infra/docker-compose.yml`،
`LICENSE`، `.gitignore`، و`README.md` قصير (ما المشروع،
تشغيل/اختبار، روابط uao-doc/uao-map). الوثائق إلى `uao-doc`،
والخارطة والبوابات والقرارات وADR والمجموعة الذهبية إلى
`uao-map`.

## الجرد (sha256 للشجرة المحلية، 2026-12-29)

أُعيد توليده عند الشجرة المحلية المبنية على `2e95bb6` بعد
إصلاح كسور المراجع المستقل عليها (إعادة القياس وفروقها في
قسم «إعادة قياس قسم 2» بعد الجدول؛ كان قديمًا بـ15 مخالفة عند
المنشور `e4080e5` حسب التوجيه). الجرد للملفات المتعقَّبة فقط
(`git ls-files -z`، فالأسماء غير ASCII لا تُقتبس وتخرج صامتة)؛
ملف محلي غير متعقَّب لا يدخله، وبلا فهرس git عامل (نسخة
`git archive` أو `.git` معطوب) يرفض السكربت بصوت عالٍ بدل
جرد ما على القرص صامتًا. ويشترط أن يكون جذر السكربت هو
`git rev-parse --show-toplevel` نفسه: نسخة أرشيف متداخلة
داخل مستودع أب كانت تُجرَد من فهرس الأب، فغير المتعقَّبة
منها تولّد خرجًا فارغًا بـ`rc=0` صامتًا؛ الآن يرفض الوضعان
(توليد و`--verify`) برسالة تسمي toplevel. يُعاد توليده
بـ`python scripts/repo_split_inventory.py`
ويُتحقق بـ`python scripts/repo_split_inventory.py --verify`
(يطبع `0 mismatches` إن طابق الجرد الشجرة في sha256 والوجهة
والقرّاء معًا، وبالمقارنة بالعكس أيضًا: صف بلا ملف في الشجرة
— حذف ملف مجرود أو صف مكرر — مخالفة تحمّر التحقق). عمود القرّاء: ملفات شيفرة/سير عمل تذكر
**المسار الكامل** للملف (بصيغة `/` أو مكوّنات `join`/`Path`
مقتبسة، بحدّ اسم قبل المكوّن الأول؛ لا الاسم وحده — قرّاء
README بالإيجابيات الكاذبة من ملفات بنفس الاسم أُصلحوا في
R-10 باختبار يفشل قبل وينجح بعد؛ عيّنة محسوبة، لا ادعاء
اكتمال دلالي) — كل قارئ في tests/scripts/.github يجب فك
ارتباطه قبل حذف ملفه (قسم 2.3). تعليقات `src/` التي تذكر
وثائق تبقى كما هي؛ `src/` لا يُعدَّل للفصل.

| الملف | sha256 | الوجهة | قرّاء (شيفرة/CI) |
|---|---|---|---|
| `CHANGELOG.md` | 9f11a627afa54dae2bc523c92310b7f200f85a8ef8a49cd1ba4589d21a61948a | uao-doc | tests/test_directive14.py,tests/test_directive_stage1.py,tests/test_docs_measurement_sec11.py,tests/test_repo_split_inventory.py |
| `DELIVERY.md` | e47331ff71b2f7bcea2fed3863f2bd9039448416bf5d241c26a76733da806e8b | uao-doc | scripts/update_doc_numbers.py,tests/test_audit_ed11.py,tests/test_audit_ed8.py,tests/test_directive12.py,tests/test_directive14.py,tests/test_directive16.py,tests/test_docs_measurement_sec11.py,tests/test_reaudit_r6.py |
| `LEARNING.md` | d9b455e1241ac728ae5b45fe200eae14980df66a2cc40157687e2293a8770db5 | uao-doc | - |
| `METRICS.md` | 999618dc82aa850bd2d630622e249830491ce5c54a055d75d3c8893a106d1321 | uao-doc | scripts/benchmark.py,scripts/update_doc_numbers.py,src/uaoxxx/gateway.py,tests/test_directive12.py,tests/test_directive14.py,tests/test_docs_measurement_sec11.py |
| `MILESTONES.md` | 47c881aff121b217eee7c5b2a2c10c17d293e9b95b51226abb0a2c776de24ca5 | uao-map | scripts/repo_split_inventory.py |
| `OWNER_QUESTIONS.md` | 23bc68e9b754de575e1120ba52bba8fd9b69a4f182f86135aa09801a39c0b155 | uao-map | scripts/repo_split_inventory.py,tests/test_directive14.py,tests/test_directive_stage1.py |
| `PROGRESS.md` | 999dd45e48ac668492369ab18edbe2bb08369cc8577ff893ed2687e3ffd2cf42 | uao-doc | tests/test_audit25.py,tests/test_directive14.py,tests/test_docs_measurement_sec11.py |
| `README.md` | 61b45c90bf6440d89be26d82f7271c96a1a1ced6e719976000e37c41f7d3aaa9 | uao (short, rewritten) | scripts/post_owner_step.py,scripts/repo_split_inventory.py,tests/test_audit25.py,tests/test_audit_comprehensive_runtime.py,tests/test_audit_ed11.py,tests/test_audit_ed8.py,tests/test_audit_section9.py,tests/test_check_docs.py,tests/test_directive12.py,tests/test_directive13.py,tests/test_directive14.py,tests/test_directive15.py,tests/test_directive16.py,tests/test_directive17.py,tests/test_directive_stage3.py,tests/test_reaudit_r6.py,tests/test_repo_split_inventory.py |
| `SECURITY.md` | b17e6d383b4f2bf7b69c1cd626e89b912d67b7fdf60a37e70696d83d5e97a0b5 | uao-doc | src/uaoxxx/kernel_lock.py,src/uaoxxx/shell.py,tests/test_audit_ed11.py,tests/test_directive12.py,tests/test_directive14.py,tests/test_directive16.py,tests/test_directive_stage1.py,tests/test_reaudit_r6.py |
| `STATUS.md` | 2b4899ed50aa4c0f5dbe8c6572755f4edabf4375424c095a96b8d500a8277a8f | uao-doc | scripts/post_owner_step.py,scripts/update_doc_numbers.py,tests/test_audit_ed11.py,tests/test_audit_ed8.py,tests/test_audit_section10.py,tests/test_audit_section11.py,tests/test_directive12.py,tests/test_directive14.py,tests/test_directive16.py,tests/test_docs_measurement_sec11.py |
| `docs/ADVERSARIAL_AUDIT_2026-12-25.md` | 65ec0877062414874ab8c7e6ed6810927e3d0081624efede328f8dde796f60f4 | uao-doc | scripts/check_commit_references.py |
| `docs/ARCHITECTURE.md` | 303cf0e4b2795d692c9a9a814efb29be98f0fc79f2ae5d55da004ec2acc7e5d5 | uao-doc | tests/test_audit_section11.py |
| `docs/AUDIT_REMEDIATION.md` | e790ecd17a103cdf308b7e93b54c6cd07207a682afd715695c6c240c818a9d46 | uao-doc | .github/workflows/training.yml,scripts/update_doc_numbers.py,src/uaoxxx/approvals.py,src/uaoxxx/delegation.py,src/uaoxxx/ipc.py,src/uaoxxx/kernel.py,src/uaoxxx/learning.py,src/uaoxxx/policy.py,src/uaoxxx/store.py,tests/test_audit_ed8.py,tests/test_audit_f_remediation.py,tests/test_audit_section11_security.py,tests/test_directive12.py,tests/test_directive13.py,tests/test_directive14.py,tests/test_directive15.py,tests/test_directive16.py,tests/test_directive17.py,tests/test_docs_measurement_sec11.py |
| `docs/COMMIT_MAP.md` | 0fdac2e96e4ce0ed2520139ff7a4b55ee7f9e2df7ac02a6576fa531932ce1c1a | uao-doc | scripts/check_commit_references.py,tests/test_directive16.py,tests/test_directive17.py |
| `docs/CONTRADICTIONS.md` | d2bbfc6b0929897744bbafcaaca3574a95579581eaf9b449b05963c7da7f0235 | uao-doc | - |
| `docs/DESIGN_KERNEL.md` | 5b245a9cb6039fe69a0100fc99dfc5f9e0c376fb6fe694b8b9ac8f5556e6cd12 | uao-doc | - |
| `docs/DESIGN_LEARNING.md` | cc9390e3de173c4a2069448387f9b62ffd386ad69a3d1c95874125e847535cd6 | uao-doc | - |
| `docs/DESIGN_METRICS.md` | 51c30afdb507980a6bdf1ef829e519caedfe8359b11abc92f86f030a096e3446 | uao-doc | - |
| `docs/DESIGN_SHELL.md` | b47223f6e58db65b19871d9a4c7e6eacc85c94480b41842a744ef31fc990b810 | uao-doc | tests/test_docs_measurement_sec11.py |
| `docs/GAPS.md` | 21cd013625a7c13ae9b64a01d7ba5ec512a5c8b334563ccef32007f43bb711d9 | uao-map | scripts/repo_split_inventory.py,src/uaoxxx/policy.py,src/uaoxxx/store.py,tests/test_directive12.py,tests/test_directive14.py,tests/test_directive16.py,tests/test_directive_stage1.py,tests/test_docs_measurement_sec11.py |
| `docs/GATES.md` | d74060296ed98540ace4590ea1b4219345da6c874cc84e949e7c4dc4ab3f6d70 | uao-map | .github/workflows/training.yml,scripts/measure_stage3.py,scripts/repo_split_inventory.py,scripts/verify_roadmap.py,scripts/verify_roadmap_v3.py,src/uaoxxx/contracts.py,tests/test_audit_ed11.py,tests/test_directive12.py,tests/test_directive13.py,tests/test_directive14.py,tests/test_directive16.py,tests/test_directive_stage3.py,tests/test_directive_stage4.py,tests/test_docs_measurement_sec11.py,tests/test_repo_split_inventory.py |
| `docs/LEARNING_AND_EVOLUTION.md` | 550320cb62d05d5a1beefc6ea9fd046bcb62bbba564ebd9fa066e19658d3b06c | uao-doc | - |
| `docs/M0_OWNER_SIGNOFF.md` | 57f5f1c175025311e9bf7162fa71e39bae4f08a44654d3e1e490ede7204e793d | uao-map | scripts/repo_split_inventory.py,tests/test_directive_stage3.py |
| `docs/M0_PACKAGE.md` | 4c8d4923bb4742f1001d60084ce312137b8bd0d435cc1843fcfd4e0f5d9ab0f3 | uao-map | scripts/repo_split_inventory.py,tests/test_directive12.py,tests/test_directive16.py |
| `docs/OWNER_GITHUB_STEPS.md` | 77b4989869c9b221aa4a8adf443946ea78122bcab495a5922ef9f2ea9c99cc68 | uao-doc | tests/test_audit_comprehensive_runtime.py,tests/test_audit_ed11.py,tests/test_audit_ed8.py,tests/test_directive12.py,tests/test_directive14.py,tests/test_directive16.py,tests/test_docs_measurement_sec11.py |
| `docs/REVIEW_LOG.md` | fc546d16f4b7131bca6395eabb4e3020f81adddcdd56005d158600a0cc98f767 | uao-doc | tests/test_directive14.py |
| `docs/ROADMAP.md` | e056eb33e3acd7c955f470895eae13806525ec67a6f7b860e7eedf98697edf7e | uao-map | scripts/repo_split_inventory.py,tests/test_directive14.py,tests/test_directive_stage3.py,tests/test_docs_measurement_sec11.py |
| `docs/TEST_PROGRAM.md` | 6c607adb41582d3375801e38541e42e2391278e5ce56a62632957ee00751c290 | uao-doc | tests/test_directive12.py,tests/test_directive14.py,tests/test_directive16.py,tests/test_docs_measurement_sec11.py |
| `docs/V3_CONFLICTS.md` | 4b7edc11bd024f016ef100a15d857822962a49a87170af4ec5989efd6e026147 | uao-map | scripts/check_commit_references.py,scripts/repo_split_inventory.py,scripts/verify_roadmap.py,src/uaoxxx/contracts.py,tests/test_directive14.py,tests/test_directive16.py,tests/test_directive_stage2.py,tests/test_directive_stage3.py |
| `docs/adr/ADR-001.md` | d19a772475f9aefe4fda5cf08758d5b133c81439ef9b4a87b6cfa10303875223 | uao-map | tests/test_directive14.py,tests/test_directive_stage3.py,tests/test_docs_measurement_sec11.py |
| `docs/adr/ADR-002.md` | e903b8d279810b806e8a83d027a8f99dd862dd3f558a0f4d47697ac563c52196 | uao-map | tests/test_directive_stage3.py |
| `docs/adr/ADR-003.md` | 7afd13bea38af1a1e57050c8000070c14f2a0887fed704825110d74f984f5f8a | uao-map | tests/test_directive_stage3.py |
| `docs/adr/ADR-004.md` | 0ad4e129cdc04b7f416968b9822854df957b846433835b2cafbca70748a9ea0d | uao-map | tests/test_directive_stage3.py |
| `docs/adr/ADR-005.md` | 50e8c28e3ed24b5d4498b93813ba08b8c0c5af41959b16f3f2b6279eb364b98f | uao-map | tests/test_directive_stage3.py |
| `docs/adr/ADR-006.md` | 43cacfc0cc43743e20e8615867d6db756ea582b5adb3784e65aa81e5d8af3048 | uao-map | tests/test_directive_stage3.py |
| `docs/adr/ADR-007.md` | f481d7ebe33307a29b11f438a6009043af0a7039399a12cee77fc4ea0ab728d0 | uao-map | tests/test_directive_stage3.py |
| `docs/adr/ADR-008.md` | f512935bf56d3e2c839b9a2f6671721cb2d6714bc4cb97f8e925a7a34f9ddc79 | uao-map | tests/test_directive_stage3.py |
| `docs/adr/ADR-009.md` | 3aff8de57fc0805ac0179fe1a81395604481e290850b9b5ee17e5a1592a8f5b0 | uao-map | tests/test_directive_stage3.py |
| `docs/adr/ADR-010.md` | 8a8f851d4e3f608e70ad87adecece4bf3d4a1f991087e9990872bff2d09339c8 | uao-map | tests/test_directive_stage3.py |
| `docs/adr/ADR-011.md` | 70dae640f653e62e64974733a171ca27c39bce15d3a8e840e543a747dc510f26 | uao-map | tests/test_directive_stage3.py |
| `docs/adr/ADR-012.md` | 6bf7a8141c55dbfcd34f128f7cbee4db18f8eb1fa91086ad4eb54eadfb72d063 | uao-map | tests/test_directive_stage3.py |
| `docs/cards/model-dataset-card-addendum.md` | 4bf845e86e2074bc605ece4a679777835dbfea890d04341086e2dfb8ce7a6b6a | uao-doc | tests/test_directive14.py,tests/test_directive_stage3.py |
| `docs/golden/gs-v1.0-draft.manifest.json` | 21890ff109e33623d698866d87660f23fb2a0bef066667e7ebec166e3fd45741 | uao-map | scripts/measure_stage3.py,scripts/measure_stage4.py,scripts/repo_split_inventory.py,tests/test_directive_stage3.py |
| `docs/measurements/stage3-measurements.json` | 5a490a43b26893b1381d97d247fc39af3b24c45e2c4846d65d86772f7fafcbba | uao-doc | scripts/measure_stage3.py |
| `docs/measurements/stage4-measurements.json` | 98b191087980a54ac319a2ebf13ce2f228def23beacbe791e5c1e557037c3ee4 | uao-doc | scripts/measure_stage4.py,tests/test_audit_ed11.py,tests/test_docs_measurement_sec11.py |
| `infra/README.md` | c75645d8d5d41fb6fc8eb198ec9319992807b2a8622a3c7b9b42143e61a423db | uao-doc | tests/test_reaudit_r6.py,tests/test_repo_split_inventory.py |
| `infra/containers/README.md` | 1c2c3729b975d20bde06a830812c5301f4f3ad118329652da696dd02b1733d28 | uao-doc | - |
| `infra/ha/README.md` | b29c5500069b9e0c9a179de5d808b625fdba3544ba3b8a4d2546b565f5031830 | uao-doc | tests/test_docs_measurement_sec11.py,tests/test_repo_split_inventory.py |
| `infra/idp/README.md` | 5ccc5040360fe8c1280a9e98aade809a3316af5dc41f9ad934afbace7044a162 | uao-doc | tests/test_docs_measurement_sec11.py |
| `infra/kms/README.md` | 0bee17292a5e10b66316c15141ae556b82f662e5ca057b9bc22d8dd6d2515583 | uao-doc | tests/test_docs_measurement_sec11.py |
| `training/OPERATIONAL.md` | 0d01f8edea6117ee12bacb7da1e1da21abca5f85229a3cfc7144e9ca1bb0ff32 | uao-doc | - |
| `training/README.md` | 1437eb2aca9d3bc3992322e150e745ae635850365af4ea91df4e0afdd3fa940f | uao-doc | tests/test_directive12.py,tests/test_repo_split_inventory.py |

## إعادة قياس قسم 2 بعد كسور المراجع على `2e95bb6` (محلي، 2026-12-29)

**النطاق:** شجرة محلية على `2e95bb6` مع إصلاحات كسور المراجع
المستقل الأربعة في سكربت الجرد واختباراته؛ لا دفع ولا دمج،
والحكم للمراجع على الشجرة المنشورة لاحقًا.

**القياس:** توليد الجرد من الشجرة ثم `--verify` بالمقارنة
بالاتجاهين. الصفوف 52 كما كانت: 30 إلى `uao-doc` و21 إلى
`uao-map` و`README.md` يبقى. قبل إعادة توليد الجدول أعطى
`--verify` أربع مخالفات مسماة (`DELIVERY.md` و`METRICS.md`
و`STATUS.md` و`docs/AUDIT_REMEDIATION.md`)؛ بعدها
`0 mismatches`.

**الفروق عن جدول `2e95bb6`:** أربعة صفوف تغيّر sha256 وحده
— الملفات الأربعة أعلاه، بسبب تحديث عدد الاختبارات المولّد
فيها من 710 إلى 714 بإضافة اختبارات الكسور الأربعة — و48
صفًا مطابقة حرفيًا، وصفر صف مضاف أو محذوف، وصفر تغيير في
الوجهات أو القرّاء. أي فرق آخر في إعادة قياس لاحقة يجب أن
يظهر مخالفة مسماة لا أن يمر صامتًا.

**مسابير الكسور الأربعة (فشل قبل الإصلاح، نجاح بعده، وطفرة
قُتلت لكل حارس):** حذف ملف مجرود أو تكرار صفه يحمّر
`--verify` بعد أن كان يعطي `0 mismatches`؛ ملف متعقَّب باسم
عربي يدخل الجرد (`git ls-files -z`) بعد أن كان يخرج مقتبسًا
صامتًا؛ بلا `.git` أو بـ`.git` معطوب يرفض السكربت
(`rc=2` ورسالة تسمي git) بدل fallback صامت، وفي نسخة
`git archive` تتخطى الاختبارات الثلاثة المعتمدة على فهرس
git تخطيًا معلنًا مبررًا بدل الفشل؛ ومسبار غير المتعقَّب
باسم فريد وإنشاء حصري فلا يدهس ملفًا قائمًا ولا يحذفه
(قبل الإصلاح حذف ملف sentinel قائمًا). المجموعة الكاملة
محليًا بـ`.venv`: ‏714 اختبارًا، `OK (skipped=1)`، والعدد
المولّد في الوثائق 714.

## كسر النسخة المتداخلة بعد `2a07622` (محلي، 2026-12-29)

**الكسر:** نسخة أرشيف بلا `.git` خاص متداخلة داخل مستودع
أب: `git -C <nested> ls-files` يجيب من فهرس الأب، فالنسخة
غير المتعقَّبة في الأب جردها فارغ ووضع التوليد خرج
`rc=0` بخرج فارغ صامت (و`--verify` بـ`0 mismatches` على
خطة فارغة). **الإصلاح:** اشتراط
`git rev-parse --show-toplevel` مساويًا جذر السكربت
(realpath للطرفين) قبل أي جرد، في الوضعين، ورفض بـ`rc=2`
ورسالة تسمي toplevel والجذر — سواء تعقّب الأب ملفات
النسخة أم لا. اختبار فشل قبل الإصلاح بنفس الصورة
(`0 == 0`، خرج فارغ) ونجح بعده؛ طفرتان قُتلتا: حذف
الاستدعاء، وإضعاف المساواة إلى فحص بادئة أصل/نسل.
**الأرقام محليًا:** الجرد 52 صفًا كما كان (30/21/1)،
وأربعة صفوف تغيّر sha256 وحده بسبب عدد الاختبارات
المولّد 714←715 (`DELIVERY.md` و`METRICS.md` و`STATUS.md`
و`docs/AUDIT_REMEDIATION.md`)، و`--verify` يعطي
`0 mismatches`، والمجموعة الكاملة بـ`.venv` ‏715 اختبارًا
`OK (skipped=1)`. عولج محليًا بانتظار تحقق مستقل على
الشجرة المنشورة؛ لا دفع ولا دمج ولا توقيع.

## فك الارتباط المطلوب قبل أي حذف (قسم 2.3) — ملغى جزئيًا

**ملغى بتوجيه 2026-12-29 فيما يخالفه:** لا تنتقل الحرّاس إلى
CI الوجهتين؛ تبقى الاختبارات في `uao` وتقرأ من الوحدتين
الفرعيتين المثبّتتين عبر المحلِّل (قسم 4 من التوجيه). البنود
أدناه سجل تاريخي.

1. اختبارات الكود لا تعتمد على نثر الوثائق: الدليل
   `rg -l '\.md' tests` لا يعيد اختبارًا يقرأ `.md` غائبًا
   بعد الحذف (يبقى README القصير و`artifacts/**/README.md`).
2. فحوص اتساق الوثائق (`update_doc_numbers.py` وأجزاء
   `test_docs_*`/`test_directive_*`) تنتقل إلى uao-doc/uao-map
   بـCI خاص: أخضر، وأحمر مقصود عند تغيير رقم واحد — التناقض
   بين المعلن والمقاس يجب أن يبقى مكتشفًا آليًا.
3. أرقام الكود (اختبارات/وحدات/تغطية) قابلة للحساب من uao وحده.
4. `docs/GATES.md` وسير العمل: خطوة training.yml التي تقرأ
   GATES تُنقل/تُعاد صياغتها دون إخفاء فشل
   `verify_roadmap_v3.py` (N-05).
5. `verify_roadmap_v3.py` مكانه الحاجب `uao-map/roadmap/v3/`
   (179/0 على الحزمة الكاملة)، لا `continue-on-error` هناك.

## الحذف (لاحق، لم يُنفَّذ)

PR واحد `split: remove docs moved to uao-doc/uao-map` يحذف فقط
ما ثبتت مطابقته sha256 في المستودع الجديد، بدليل: قائمة
المحذوف+sha256+موضعه، `git diff --stat` حذف فقط بلا `src/`،
عدد اختبارات مبرَّر الفرق بالأسماء المنقولة،
`RELEASE CHECK PASSED`، verify-lock صالح بلا إعادة توقيع،
CI أخضر. تاريخ git في uao لا يُعاد كتابته.

**قائمة الحذف المغلقة — عُدّة CI الانتقالية (P11-04):**
فور لصق المالك عُدّة `docs/repo-split-ci/` في `uao-doc`
و`uao-map` وتفعيل CI فيهما، تُحذف من `uao` في PR الحذف
نفسه (أو PR فوري مستقل إن سبق اللصقُ مراحلَ الفصل):
`docs/repo-split-ci/check_docs.py`،
`docs/repo-split-ci/uao-doc/.github/workflows/docs-ci.yml`،
`docs/repo-split-ci/uao-map/.github/workflows/docs-ci.yml`،
و`tests/test_check_docs.py` (اختبارها؛ حذفه مبرَّر الفرق
بالاسم، إذ الفاحص نفسه انتقل إلى المستودعين). لا تبقى
العُدّة في `uao` بعد اللصق ولا تُطوَّر هنا؛ أي إصلاح لاحق
للفاحص يكون في موضعه الجديد في المستودعين الخاصين.

**قائمة الحذف المغلقة — عدّة التوجيه 12 الانتقالية (كسر
مراجع 3):** كل بند بمالك وشرط حذف/تحديث، ولا يبقى أيها في
`uao` بعد تحقق شرطه:

| البند | المالك | شرط الحذف/التحديث |
|---|---|---|
| `docs/mirror-kits/` (كلها) | قرار الدفع للمالك؛ الحذف بيد المنفّذ في PR وثائق | تُحذف كلها من `uao` في أول PR وثائق تالٍ فور دفع المالك محتوياتها إلى المرآتين وبطاقتي HF، أو قراره المكتوب بعدم الدفع؛ لا تُطوَّر هنا بعد الدفع |
| `scripts/mirror_reference.json` | قرار مزامنة المرآتين للمالك؛ التحديث بيد المنفّذ | عند مزامنة المالك تُستبدل بلقطة `git ls-tree HEAD` حية من المرآتين بمصدر وتاريخ جديدين، وتُحدَّث مع كل مزامنة لاحقة؛ تُحذف مع `--verify-mirrors` حين يطابق جدول الخطة المرآتين الحيتين ويُستغنى عن المقارنة بقائمة معلنة |
| `scripts/post_owner_step.py` | المنفّذ بعد آخر خطوة مالك؛ الدمج للمالك | يُحذف مع `tests/test_directive13.py` (أو تُزال تأكيداته) في PR حذف آخر عدّة انتقالية، بعد أن تُستبدل القائمة المرجعية بلقطة حية وتُحذف العدّات المدفوعة؛ قبل ذلك هو إجراء U-4 الجاهز حرفيًا ولا يُحذف |
| `tests/test_directive12.py` | المنفّذ في PR حذف العدّة نفسه؛ الدمج للمالك | يُحدَّث أو يُحذف في PR حذف `docs/mirror-kits/` نفسه حتى لا يحمر على عدّة محذوفة: تُزال/تُعاد توجيه تأكيدات العدّة وبطاقتي HF، وحارس `continue-on-error` يُعاد توجيهه إلى الـworkflow الحي بعد لصق عدّة M-02 أو يُحذف معها، وما بقي من حراس GATES يبقى أو ينتقل باسمه؛ لا يُترك مشيرًا إلى ملفات محذوفة |

## قرار مالك معلّق (قسم 2.5) — حسمه توجيه 2026-12-29

حسمه التوجيه (قسما 0 و12): يبقى الظهور كما هو مع التخطي
المعلن في الوضع الحر. النص أدناه سجل تاريخي.

`uao` عام و`LICENSE` احتكاري سري يفترض مستودعًا خاصًا —
تناقض قائم. قرار المالك: خاص أم تغيير ترخيص. حتى يقرر،
لا يُنقل إلى `uao` شيء من المستودعين الخاصين، ولا حذف هنا.

## ملحق: حصر القرّاء المحلي (مرحلة 1 أولية، 2026-12-29)

**النطاق:** شجرة محلية مبنية على `92debb9` بعد إصلاح جرد
المرحلة 0 (710 اختبارات). هذا ليس إغلاقًا للمرحلة 1: إغلاقها
يكون على `uao@S` المنشور وبقبول المالك للحصر.

**المنهج (مكافئ قابل للفشل، لا حرفي 4.5):** الحذف الفردي مع
المجموعة الكاملة 51 مرة × نحو 115 ثانية ≈ 98 دقيقة، فاستُبدل
ب: (1) تتبع فتح فعلي (`sys.addaudithook`) أثناء مجموعة كاملة،
(2) حذف جماعي للـ51 ومجموعة كاملة: 710 اختبارات، 35 خطأ
وفشل واحد في 11 وحدة — مطابق لرقم التوجيه على 709 قبل إضافة
اختبار الجرد الجديد، (3) حذف فردي لكل ملف مع تشغيل اختباراته
المتتبعة، (4) للملفات الـ15 بلا اختبار مكسور: حذف فردي مع
الوحدات الـ11 كاملة (165 اختبارًا لكل ملف، كلها خضراء).
الفرق عن 4.5 الحرفي: لم تُشغَّل المجموعة الكاملة بعد كل حذف
فردي للملفات الـ36 ذات القرّاء؛ فاختبار يقرأ ملفًا دون أن
يفتحه في التشغيل المتتبع (مسار مشروط لم يُسلك) قد يفلت،
ويُخفف ذلك تطابق مجموعة الحذف الجماعي مع اتحاد المتتبع
(36=36، عدا اختبار الجرد الجديد واختبار يقرأ ولا ينكسر).
نتيجته: 36 ملفًا يكسر حذفها اختبارًا واحدًا على الأقل
(80 واقعة كسر)، و15 بلا اختبار مكسور. «ذكر» في عمود
السكربتات يعني ذكر مسار في شيفرة/تعليق، لا قراءة.

| الملف | الوجهة | اختبارات تنكسر بحذفه فرديًا | سكربتات/CI |
|---|---|---|---|
| `CHANGELOG.md` | uao-doc | test_directive_stage1.py::test_l02_main_protection_docs_match_measured<br>test_docs_measurement_sec11.py::test_workflow_name_and_no_pip_upgrade_locally | — |
| `DELIVERY.md` | uao-doc | test_audit_ed11.py::test_status_delivery_name_main_99dc340_not_ec23b66<br>test_audit_ed8.py::test_current_state_docs_carry_ed8_qualifier<br>test_docs_measurement_sec11.py::test_verify_roadmap_steps_and_179_scope<br>test_reaudit_r6.py::test_genesis_variable_documented | update_doc_numbers.py --check (CI training.yml:41) يكسر |
| `LEARNING.md` | uao-doc | — | — |
| `METRICS.md` | uao-doc | test_docs_measurement_sec11.py::test_serve_numbers_carry_skip_lock_qualifier | update_doc_numbers.py --check (CI training.yml:41) يكسر؛ benchmark.py ذكر تعليق فقط |
| `MILESTONES.md` | uao-map | — | ذكر فقط: scripts/repo_split_inventory.py |
| `OWNER_QUESTIONS.md` | uao-map | test_directive_stage1.py::test_l02_main_protection_docs_match_measured | ذكر فقط: scripts/repo_split_inventory.py |
| `PROGRESS.md` | uao-doc | test_audit25.py::test_progress_latest_line_corrected_in_place<br>test_docs_measurement_sec11.py::test_verify_roadmap_steps_and_179_scope<br>test_docs_measurement_sec11.py::test_workflow_does_not_read_hf_token_secret | — |
| `SECURITY.md` | uao-doc | test_audit_ed11.py::test_security_declares_lock_excludes_deps_and_training<br>test_audit_ed11.py::test_status_delivery_name_main_99dc340_not_ec23b66<br>test_directive_stage1.py::test_l02_main_protection_docs_match_measured<br>test_directive_stage1.py::test_revocation_docs_match_implementation<br>test_reaudit_r6.py::test_genesis_variable_documented | — |
| `STATUS.md` | uao-doc | test_audit_ed11.py::test_status_delivery_name_main_99dc340_not_ec23b66<br>test_audit_ed8.py::test_current_state_docs_carry_ed8_qualifier<br>test_audit_section10.py::test_status_documents_retrospective_signature_limit<br>test_audit_section11.py::test_limits_documented_not_claimed_fixed<br>test_docs_measurement_sec11.py::test_n13_row_and_98_historical<br>test_docs_measurement_sec11.py::test_serve_numbers_carry_skip_lock_qualifier<br>test_docs_measurement_sec11.py::test_verify_roadmap_steps_and_179_scope | update_doc_numbers.py --check (CI training.yml:41) يكسر |
| `docs/ADVERSARIAL_AUDIT_2026-12-25.md` | uao-doc | — | — |
| `docs/ARCHITECTURE.md` | uao-doc | test_audit_section11.py::test_limits_documented_not_claimed_fixed | — |
| `docs/AUDIT_REMEDIATION.md` | uao-doc | test_audit_ed8.py::test_four_published_failures_named<br>test_docs_measurement_sec11.py::test_n13_row_and_98_historical | update_doc_numbers.py --check (CI training.yml:41) يكسر |
| `docs/COMMIT_MAP.md` | uao-doc | — | — |
| `docs/CONTRADICTIONS.md` | uao-doc | — | — |
| `docs/DESIGN_KERNEL.md` | uao-doc | — | — |
| `docs/DESIGN_LEARNING.md` | uao-doc | — | — |
| `docs/DESIGN_METRICS.md` | uao-doc | — | — |
| `docs/DESIGN_SHELL.md` | uao-doc | test_docs_measurement_sec11.py::test_contexts_below_target_disclosed<br>test_docs_measurement_sec11.py::test_mcp_adapter_is_mock_and_disclosed | — |
| `docs/GAPS.md` | uao-map | test_directive_stage1.py::test_revocation_docs_match_implementation<br>test_docs_measurement_sec11.py::test_anchor_proof_declares_unverifiable<br>test_docs_measurement_sec11.py::test_contexts_below_target_disclosed<br>test_docs_measurement_sec11.py::test_domain_pack_has_no_consumer_and_is_disclosed<br>test_docs_measurement_sec11.py::test_m1_missing_items_listed<br>test_docs_measurement_sec11.py::test_mcp_adapter_is_mock_and_disclosed<br>test_docs_measurement_sec11.py::test_serve_numbers_carry_skip_lock_qualifier<br>test_docs_measurement_sec11.py::test_stale_throughput_numbers_not_current | ذكر فقط: scripts/repo_split_inventory.py |
| `docs/GATES.md` | uao-map | test_audit_ed11.py::test_gates_shows_max_beside_p95_from_measurement_file<br>test_directive_stage3.py::test_gates_all_metrics_and_no_go<br>test_directive_stage4.py::test_cases_distinct_isolated_no_confidence_claim<br>test_docs_measurement_sec11.py::test_coverage_gate_absent_and_negated<br>test_docs_measurement_sec11.py::test_m1_missing_items_listed<br>test_docs_measurement_sec11.py::test_no_independent_truth_claim_in_gates<br>test_docs_measurement_sec11.py::test_serve_numbers_carry_skip_lock_qualifier<br>test_docs_measurement_sec11.py::test_sybil_test_exists_by_true_name<br>test_docs_measurement_sec11.py::test_verify_roadmap_steps_and_179_scope<br>test_repo_split_inventory.py::test_candidates_tracked_only | verify_roadmap.py:196 (CI training.yml:45) يكسر |
| `docs/LEARNING_AND_EVOLUTION.md` | uao-doc | — | — |
| `docs/M0_OWNER_SIGNOFF.md` | uao-map | test_directive_stage3.py::test_m0_drafts_unsigned_complete | ذكر فقط: scripts/repo_split_inventory.py |
| `docs/M0_PACKAGE.md` | uao-map | — | ذكر فقط: scripts/repo_split_inventory.py |
| `docs/OWNER_GITHUB_STEPS.md` | uao-doc | test_audit_ed11.py::test_owner_steps_say_workflow_pushed_as_ci<br>test_audit_ed11.py::test_status_delivery_name_main_99dc340_not_ec23b66<br>test_audit_ed8.py::test_rule_documented_and_local_index_mode<br>test_docs_measurement_sec11.py::test_pubkey_injection_documented_as_open | — |
| `docs/REVIEW_LOG.md` | uao-doc | — | — |
| `docs/ROADMAP.md` | uao-map | test_directive_stage3.py::test_learning_not_v3_and_normative_definition_everywhere<br>test_docs_measurement_sec11.py::test_contexts_below_target_disclosed<br>test_docs_measurement_sec11.py::test_roadmap_phase3_not_claimed_implemented<br>test_docs_measurement_sec11.py::test_verify_roadmap_steps_and_179_scope | ذكر فقط: scripts/repo_split_inventory.py |
| `docs/TEST_PROGRAM.md` | uao-doc | test_docs_measurement_sec11.py::test_coverage_gate_absent_and_negated<br>test_docs_measurement_sec11.py::test_serve_numbers_carry_skip_lock_qualifier | — |
| `docs/V3_CONFLICTS.md` | uao-map | test_directive_stage3.py::test_conflict_table_l0_and_outside_m1 | verify_roadmap.py:370 (CI training.yml:45) يكسر |
| `docs/adr/ADR-001.md` | uao-map | test_directive_stage3.py::test_m0_drafts_unsigned_complete<br>test_docs_measurement_sec11.py::test_serve_numbers_carry_skip_lock_qualifier<br>test_docs_measurement_sec11.py::test_stale_throughput_numbers_not_current | — |
| `docs/adr/ADR-002.md` | uao-map | test_directive_stage3.py::test_m0_drafts_unsigned_complete | — |
| `docs/adr/ADR-003.md` | uao-map | test_directive_stage3.py::test_m0_drafts_unsigned_complete | — |
| `docs/adr/ADR-004.md` | uao-map | test_directive_stage3.py::test_m0_drafts_unsigned_complete | — |
| `docs/adr/ADR-005.md` | uao-map | test_directive_stage3.py::test_m0_drafts_unsigned_complete | — |
| `docs/adr/ADR-006.md` | uao-map | test_directive_stage3.py::test_m0_drafts_unsigned_complete | — |
| `docs/adr/ADR-007.md` | uao-map | test_directive_stage3.py::test_m0_drafts_unsigned_complete | — |
| `docs/adr/ADR-008.md` | uao-map | test_directive_stage3.py::test_m0_drafts_unsigned_complete | — |
| `docs/adr/ADR-009.md` | uao-map | test_directive_stage3.py::test_m0_drafts_unsigned_complete | — |
| `docs/adr/ADR-010.md` | uao-map | test_directive_stage3.py::test_m0_drafts_unsigned_complete | — |
| `docs/adr/ADR-011.md` | uao-map | test_directive_stage3.py::test_m0_drafts_unsigned_complete | — |
| `docs/adr/ADR-012.md` | uao-map | test_directive_stage3.py::test_m0_drafts_unsigned_complete | — |
| `docs/cards/model-dataset-card-addendum.md` | uao-doc | test_directive_stage3.py::test_learning_not_v3_and_normative_definition_everywhere | — |
| `docs/golden/gs-v1.0-draft.manifest.json` | uao-map | test_directive_stage3.py::test_m0_drafts_unsigned_complete | measure_stage3.py:316 يكتب فيه |
| `docs/measurements/stage3-measurements.json` | uao-doc | — | measure_stage3.py:352 يكتب فيه (لا يقرؤه) |
| `docs/measurements/stage4-measurements.json` | uao-doc | test_audit_ed11.py::test_gates_shows_max_beside_p95_from_measurement_file<br>test_docs_measurement_sec11.py::test_serve_numbers_carry_skip_lock_qualifier | measure_stage4.py:776 يكتب فيه (لا يقرؤه) |
| `infra/README.md` | uao-doc | test_reaudit_r6.py::test_genesis_variable_documented | — |
| `infra/containers/README.md` | uao-doc | — | — |
| `infra/ha/README.md` | uao-doc | test_docs_measurement_sec11.py::test_infra_readmes_declare_untested | — |
| `infra/idp/README.md` | uao-doc | test_docs_measurement_sec11.py::test_infra_readmes_declare_untested | — |
| `infra/kms/README.md` | uao-doc | test_docs_measurement_sec11.py::test_infra_readmes_declare_untested | — |
| `training/OPERATIONAL.md` | uao-doc | — | — |
| `training/README.md` | uao-doc | — | — |

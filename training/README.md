# حلقة التدريب المشتركة — المنسّق + النموذج الداخلي

- **النواة لا تُدرَّب** ولا أوزان لها. المنسّق (`orchestrator_ranker`) والنموذج
  الداخلي (`domestic_model` + context adapters) يقترحان ويرتّبان فقط؛ النواة تقرّر.
- دورة واحدة: جمع seed موسوم ← تجميد dataset ببصمة sha256 وتوقيع Ed25519
  (المفتاح الخاص خارج المستودع، لا يُلتزم أبدًا) ← تدريب الاثنين على نفس
  اللقطة ← تقييم (Monotonic Safety / Replay / Held-out / Bias / Alignment)
  ← مرشحون في `artifacts/hf/model/{orchestrator,domestic_model}/candidates/`
  + manifests موقعة + anchor proof.
- **لا ترقية `latest/` من خط الأنابيب أبدًا** — تتطلب موافقة svvvuy أو إعفاء مالك موثقًا لهذه المراحل، وينفّذها الأب/المالك (`pipeline.promote_to_latest`).
- الرفع: `python -m training.upload_hf` (dry-run) و`--execute` مع `HF_TOKEN`
  من البيئة فقط. بلا توكن يفشل مغلقًا.
- بيانات الدورة الأولى seed اصطناعية حتمية موسومة — ليست بيانات تشغيل حقيقية.
- الدورة 2 (`python -m training.pipeline 2`): 900 سيناريو فعلي عبر
  ToolGateway/النواة (`kernel_scenarios.py`) ونتائجها من سجل التدقيق —
  kernel-generated outcomes، ليست بيانات إنتاج. candidate-0002 قورن
  بـcandidate-0001 على نفس held-out: لا تحسّن واضح، لا توصية ترقية.
- الدورة 3 (`python -m training.pipeline 3`): ميزات حاسمة محسوبة قبل
  قرار النواة (توقيع/تغطية سلطة/تفويض/حالة موافقة؛ لا تسريب label،
  المصدر والتوقيت في `data.py:FEATURE_PROVENANCE`)، 1200 سيناريو أوسع،
  تدريب بإسقاط رتيب أثناء التدريب. candidate-0003 قورن بـcandidate-0001
  وcandidate-0002 وablation بميزات قديمة على نفس held-out، بعتبة ترقية
  معلنة قبل النتائج في `pipeline.py:PROMOTION_THRESHOLD`: تحققت
  (Δ ‏+20.24/+7.00 نقطة مقابل latest) — توصية ترقية، تنفيذها عند الأب.
- الدورة 4 (`python -m training.shift`): اختبار إزاحة توزيع بنيوي
  لـcandidate-0003 كما هو (محاور جديدة كليًا + حدود)، بمعيار انهيار معلن
  قبل التشغيل ومقاييس balanced accuracy ضد خط أساس الأغلبية. عند الفشل
  يُدرَّب candidate-0004 على بيانات أوسع تركيبيًا مع إبقاء مجموعة الإزاحة
  ومحاورها خارج التدريب، ويُقارن بعتبة معلنة مسبقًا. التقرير الكامل في
  `artifacts/hf/model/manifests/shift_report.json`، ومجموعة الإزاحة في
  `artifacts/hf/dataset/shift_evaluation.jsonl` (تقييم فقط، لا تدريب).
- الدورة 5 (`python -m training.threshold`): إعادة تصميم عتبة قرار
  المنسّق. العتبات تُختار على validation بمحاور خاصة فقط
  (`threshold.py:THRESHOLD_CRITERION`)، والحكم مرة واحدة على إزاحة
  نهائية بمحاور جديدة كليًا؛ مجموعة الدورة 4 المكشوفة لا تُضبط عليها
  ولا تُعاد كحكم. candidate-0005 بموازنة فئات وعتبته مضمّنة في
  أوزانه (`decision_threshold`). التقرير في
  `artifacts/hf/model/manifests/threshold_report.json` (يشمل منحنى
  العتبة على validation فقط)، والبيانات في
  `validation_threshold.jsonl` و`shift5_evaluation.jsonl` (تقييم فقط).
- الدورة 6 (`python -m training.threshold6`): هامش أمان في اختيار
  العتبة — validation جديدة بمحاور خاصة وشرط reject-recall ≥90% عند
  الاختيار (درس الدورة 5: الاختيار على حافة القيد متفائل)، وحكم مرة
  واحدة على إزاحة نهائية جديدة كليًا منفصلة برمجيًا عن التدريب
  وإزاحات 4 و5 وvalidation الدورة 6. candidate-0006 بموازنة فئات
  وتدريب أوسع على محاور التدريب فقط وعتبته مضمّنة في أوزانه. التقرير
  في `artifacts/hf/model/manifests/threshold6_report.json` (منحنى
  validation كامل)، والبيانات في `validation6_threshold.jsonl` و
  `shift6_evaluation.jsonl` (تقييم فقط) و`cycle6_fresh_training.jsonl`.
- خط بيانات التشغيل (`training/operational.py`، توثيق
  `training/OPERATIONAL.md`): مسجّل يلتقط سياق ما قبل القرار بحقول
  مسموحة فقط عند الإرسال (معلمات/أسرار/معرفات خام لا تمرّ أبدًا؛
  الفاعل والمورد تجزئة بملح خارج المستودع)، واستخراج من سجل التدقيق
  (SQLite/JSONL) يوسم من النتيجة الفعلية والمصالحة الموثقة والطعن
  الموثق، ويستبعد `unknown_outcome` غير المصالَح ويحسبه منفصلًا بلا
  تخمين. بوابات جودة ترفض بصوت عالٍ، فصل زمني 70/15/15، تجميد
  ببصمة sha256 وتوقيع Ed25519، وCLI ‏collect/report/freeze.
  **لا بيانات إنتاج بعد** — مختبر على تشغيل gateway محلي فعلي موسوم
  `operational_local_test`.

## إصلاح التدقيق الشامل (H-03..H-10، M-01..M-03، M-09، M-10، M-17، L-09)

- `python -m training.remediate_audit` يعيد توليد أصول HF المحلية المصححة
  من الشجرة المنشورة بالضبط: هضم مجموعة بيانات قابل لإعادة الإنتاج من
  الملفات المنشورة (`artifacts/hf/dataset/dataset_digest.json`، موقّع، مع
  إعلان أن التوقيع التاريخي شهد على مجموعة لا تُعاد إنتاجها من المنشور)،
  مفتاح عام مثبّت (`manifests/pinned_public_key.json`، العام فقط)، سجل
  ترقية موقّع بأثر رجعي يعلن أن الترقية الأصلية لـ`latest`
  (candidate-0004) تمت بلا توقيع وعلى أرقام دورات 4–6 ملوثة بـT-05
  وسيناريوهات مكتوبة لا بيانات إنتاج وبإعفاء مراجع من المالك، وتقرير
  `manifests/audit_remediation_report.json` بالأرقام المقاسة وما لا يمكن
  إصلاحه تاريخيًا، وبطاقات HF مصححة (لا ادعاء ترخيص).
- التحقق من التخطيط المنشور المسطح: `training.pipeline.verify_bundle(
  "artifacts/hf/model")` — يفحص بيان الأوزان وسجل الترقية وهضم البيانات
  وبصمة الحزمة المنشورة، كلها مربوطة بالمفتاح المثبّت، ويفشل عند أي
  عبث أو نقص. `upload_hf` لم يعد يقول "no cycle manifest" عند وجود
  manifests مسطحة.
- بوابة ترقية مستقبلية (`evaluate_promotion_gate` + `promote_to_latest`
  مع `evaluation_records`/`require_promotion_gate=True`): كل دور يجب أن
  يكون ≥ قاعدة H-10 اليدوية على نفس السجلات (latest domestic ‏0.746
  مقابل القاعدة 0.752 على shift6)، والاعتماد على مقاييس موسومة ملوثة
  مرفوض دائمًا، وثبات `operation_known` في مجموعة التقييم مرفوض؛
  الاستثناء الوحيد لضعف القاعدة هو استثناء مالك صريح موقّع.
- صدق المقاييس: replay ‏20 حالة/4 متجهات مميزة فقط؛ "0 انتهاكات رتابة"
  مضمون بالبناء لنماذج الإسقاط الإشاري (الاضطرابات عديمة الأثر تُحسب
  منفصلة)؛ `operation_known` ثابتة في ملفات shift/validation المنشورة
  فلم تُختبر هناك. المعرّفات المستقبلية بصيغة namespace-index-hash؛
  تصادمات الماضي (1200) موثقة لا مُعاد كتابتها.

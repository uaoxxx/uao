# خط جمع بيانات التشغيل الحقيقية — Operational data pipeline

## حدّ الصدق أولًا
حتى تاريخ هذا البناء **لا توجد بيانات إنتاج**. الدورات 1–6 كلها
seed/kernel-generated من سيناريوهات مكتوبة. هذا الخط هو البنية الجاهزة
لتحويل سجل تدقيق تشغيلي حقيقي إلى بيانات تدريب فور وجود نشر حقيقي،
وقد اختُبر من الطرف إلى الطرف على تشغيل gateway محلي فعلي يُنتج سجل
تدقيق حقيقيًا (بيانات الاختبار موسومة `operational_local_test`، وليست
إنتاجًا ولا تُقدَّم على أنها كذلك).

## لماذا تسجيل (instrumentation) لا استخراج بأثر رجعي؟
سجل التدقيق التاريخي كان يحفظ `{effect, step, why}` فقط، فلا يمكن إعادة
بناء ميزات ما قبل القرار منه بعد وقوعه دون تسريب. لذلك الجمع يكون عند
الإرسال:

```python
from training.operational import OperationalRecorder
recorder = OperationalRecorder(kernel)          # source="operational"
result = recorder.record_submit(principal, authority, effect,
                                adapter_name=..., signature_hex=...,
                                approval_id=..., delegation_chain=...,
                                capability_maturity=...)
recorder.record_reconciliation(effect, evidence, resolution)  # بدليل موثّق
recorder.record_appeal(effect_id, "accept", verified=True)     # طعن محكوم
# دوريًا: AuditStore(path).save(kernel.audit)
```

قبل `gateway.submit` يحسب المسجّل متجه الميزات نفسه في
`training/data.py:FEATURE_PROVENANCE` (24 ميزة، قبل القرار فقط) ويكتب
إدخال تدقيق `request_context` بحقول مسموحة فقط، وبعد الإرسال
`request_outcome`. النواة لا تتغير ولا تُدرَّب؛ المسجّل يراقب فقط.

## ما يُجمع وما لا يُجمع
يُجمع (allowlist صريحة في `training/operational.py`):
- متجه الميزات الرقمي قبل القرار، وسياق/عملية/محوّل كفئات بسيطة.
- `actor_hash` و`resource_hash`: تجزئة بملح محلي في
  `~/workspace/uaoxxx-signing/operational_salt` (صلاحيات 600، خارج
  المستودع، لا يُلتزم أبدًا).
- النتيجة الفعلية ومصدر الوسم والطابع الزمني.

لا يُجمع أبدًا في مخرجات التدريب:
- معلمات الطلب الخام، أي سر، معرفات فاعل/مورد خام.
- أي حقل تدقيق خارج القائمة المسموحة — يُسقَط بنيويًا عند الاستخراج،
  ومختبَر بحقل حساس مزروع (`tests/test_operational.py`).

## الوسم بلا تخمين
- `executed` ← 1، `denied` ← 0.
- `unknown_outcome` المصالَح بدليل موثّق ← حسب resolution.
- `unknown_outcome` غير المصالَح ← **يُستبعد من التدريب ويُحسب منفصلًا**
  (`excluded_unknown`)، لا يُوسم تخمينًا أبدًا.
- طعن محكوم موثّق (`appeal_adjudicated`) يتجاوز النتيجة كحقيقة أرضية؛
  الطعن غير الموثّق يُسجَّل ويُتجاهل.
- سلسلة تدقيق معبث بها ← رفض كامل (fail closed) قبل أي استخراج.

## الجودة والتجميد
- إزالة تكرار مطابق، تقرير انحراف توزيع (نصف أول مقابل نصف ثانٍ لكل
  ميزة + انحراف معدل الوسم).
- بوابات ترفض بصوت عالٍ (`QualityGateError` / CLI exit 2): حد أدنى
  500 سجل، 50 لكل فئة، كسر أقلية ≥5% (قابلة للضبط، لا للتجاوز صامتًا).
- فصل **زمني** فقط 70/15/15 (train قبل validation قبل test)؛ لا خلط
  عشوائي يكسر الزمن.
- تجميد: `train/validation/test.jsonl` + `manifest.json` ببصمة sha256
  وتوقيع Ed25519 بنفس مفتاح التدريب خارج المستودع. الرفع dry-run
  افتراضيًا؛ هذه الوحدة لا ترفع شيئًا.

## CLI
```bash
PYTHONPATH=src .venv/bin/python -m training.operational collect \
  --db /path/to/audit.db --out records.jsonl
PYTHONPATH=src .venv/bin/python -m training.operational report \
  --db /path/to/audit.db
PYTHONPATH=src .venv/bin/python -m training.operational freeze \
  --db /path/to/audit.db --out-dir artifacts/operational \
  [--production]   # فقط عندما تكون البيانات إنتاجًا فعلًا
```
`--db` يقبل قاعدة SQLite (`AuditStore`) أو ملف audit بصيغة JSONL.

## التفعيل في نشر حقيقي
1. مرّر كل إرسال عبر `OperationalRecorder.record_submit` وكل مصالحة/طعن
   عبر طريقتيه، واحفظ `kernel.audit` دوريًا في `AuditStore` مع مرساة
   خارجية.
2. احمِ ملح التجزئة ومفتاح التوقيع (KMS قرار مالك، بند في
   `OWNER_QUESTIONS.md`) وحدّد سياسة احتفاظ/حذف للسجل الخام.
3. شغّل `report` دوريًا؛ لا تبدأ دورة تدريب حتى تمرّ البوابات على بيانات
   حقيقية، وعندها جمّد بـ`--production` ووثّق البصمة في تقرير الدورة.
4. أي دورة على بيانات تشغيلية تقارن بعتبة معلنة مسبقًا وبمجموعة اختبار
   زمنية لاحقة لم تُلمس، كمنهجية الدورات 4–6.

## أرقام اختبار الخط محليًا (ليست إنتاجًا)
تشغيل gateway محلي 900 إرسال عبر المسجّل: executed 328، denied 519،
unknown_outcome 53؛ سجل تدقيق 2648 إدخالًا موثّقًا. الاستخراج: 881 سجلًا
(استُبعد 19 unknown غير مصالَح؛ مصادر الوسم: denied 503، executed 328،
reconciled 34، appeal 16)، قبول 367/881 (41.66%)، تكرار مطابق 0،
أقصى انحراف ميزة 0.0718 (`approval_required`)، فصل زمني 616/132/133،
بصمة وتوقيع يتحققان. الاختبارات: 8 جديدة، والمجموع 79/79.

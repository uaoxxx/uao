# خطوات المالك على GitHub — الحالة الواقعية (R4-3)

> تصنيف معرّفات الالتزامات المذكورة في هذه الوثيقة مقابل تاريخ `main` (سلف معلن/مقابل على `main`/موسوم خارج تاريخه): `docs/COMMIT_MAP.md` قسم X-3 (2026-12-31).
> **تحديث ما بعد الدمج (2026-12-31، توجيه المنفذ 16-ب
> X-2، يتجاوز عبارات الحاضر أدناه):** دُمج PR #11 بـrebase
> فصار `main` المنشور عند `9d5f56b` وتشغيل push عليه
> 52876670307 مكتمل أخضر بقراءة المدقق (857 اختبارًا،
> سطر M0 المتوقع، تغطية 80%). خطوة `verify_roadmap_v3.py`
> على `main` الحالي بلا `continue-on-error` وتؤكد الفشل
> المعلن بالضبط؛ عبارات «خضراء ظاهريًا
> بـ`continue-on-error`» و«PR/دمج لاحق» أدناه لقطات
> تاريخية قبل الدمج. خطوات المالك الباقية: دفع عدّات
> المرآتين والمزامنة ثم capture/measure (X-4)، وقرار
> CI/حماية المرآتين، ورفع HF المصحح ومصير `HF_TOKEN`،
> ودمج PR ما بعد الدمج (X-2/X-3) بعد CI مكتمل أخضر يقرأه
> المدقق. M0–M8 كلها No-Go.

## ما بعد الدمج (W-04، لقطة تاريخية 2026-12-28): كان `main` عندئذٍ عند `99dc340` — خطوات المالك التالية آنذاك

دُمج PR #5 في 2026-12-28 فصار `main` المنشور عندئذٍ عند `99dc340`
(نموذج أوّلي موقّع لا استيفاء M0؛ M0–M8 No-Go). خطوات المالك
التالية عندئذٍ كانت: دفع دلتا الفرع المحلي، ثم CI، ثم إعادة
فحص المدقق، ثم إعادة توقيع `kernel.lock`، ثم PR/دمج بقراره.
**تجاوزتها أحداث لاحقة (تصحيح T-02، تدقيق __28 ملحق 11):**
الفرع المنشور عند `c04a5b7` موقّع من المالك
(`kernel.lock.sig` وحده منذ `d2dfa11`، بصمة `6384e833…`) وCI
تشغيل 52455305005 أخضر على 3.11 و3.12 و3.13 بـ709 اختبارات
(`skipped=1` على 3.11 و3.12)؛ فلا خطوة إعادة توقيع معلقة
لقفل `c04a5b7`، والتوقيع/CI على المنشور لا على الشجرة
المحلية: `kernel.lock.sig` متعقَّب في `main` والفرع المنشورين (blob `8c51487`)؛ غير المتعقَّبة نسخة محلية فقط في شجرة المنفّذ (تظهر `??` في `git status` محليًا لأن الفرع المحلي بُني على التزامات ما قبل الدمج، تدقيق __32 P11-03)، لا تُحتسب دليلًا على المنشور ولا تُلتزَم. الباقي بقرار
المالك عندئذٍ: PR/دمج لاحق، وM0 ما زال فاشلًا رغم خطوة
`verify_roadmap_v3.py` التي كانت عندئذٍ خضراء ظاهريًا
بـ`continue-on-error` (بعد دمج PR #11 في 2026-12-31
الخطوة على `main` بلا `continue-on-error` وتؤكد الفشل
المعلن بالضبط).
لقطة الإصدار 9 قبل الدمج: رأس الفرع المنشور عندئذٍ `ec23b66`
موقّع من المالك (بصمة قفل
`5f1601a7…` تتحقق بالمفتاح المثبّت في الكود `66b113a4…`)،
وCI أخضر على 3.11 و3.12 و3.13 (تشغيل 52333468720؛ 637
اختبارًا بلا فشل، تغطية 79%)، والإقلاع الرسمي يعمل دون
`--skip-kernel-lock`، و`release-check.sh` بوضع 100755 على
المنشور (`bee9074`، وضع فقط). نموذج أوّلي موقّع لا استيفاء
M0؛ M0–M8 كلها No-Go وS-04b مفتوح وHF بلا تحديث (R-10).
قرارا ما قبل الدمج (squash PR #5 وتصحيح عنوانه) حُسما بالدمج
الفعلي إلى `99dc340` أعلاه. لقطة الإصدار 8 التاريخية: الرأس
`e4ac68d` كان أحمر بأربعة فشلات من 612 والقفل عندئذٍ غير
موقّع وبت التنفيذ 100644 على المنشور؛ خطواتها المنفّذة كانت
بالترتيب الدقيق:

1. لصق الـworkflow المحلي على فرع `audit-r7-remediation`
   نفسه (لا PR إلى `main`)، مع تعديلات L-08/L-09/N-14 أدناه.
2. دفع محلي بموافقة المالك مع
   استبعاد `release-check.sh` من دفعات snapshot ما لم يتغير محتواه؛ دفع snapshot عبر موصّل
   GitHub لا يحفظ file modes أصلًا، وإدراج الملف يعيد وضعه
   100644 على المنشور مهما كان وضعه المحلي 100755. عند تغير
   محتواه فعلًا: خطوة مالك لإعادة بت التنفيذ على المنشور
   (أو مسار دفع يحفظ الوضع إن وُجد واختُبر) بعد الدفع.
3. تحقق ما بعد الدفع من وضع الملف على المنشور قبل أي ادعاء
   جاهزية: `git ls-tree <published-head> release-check.sh`
   يجب أن يظهر 100755؛ إن ظهر 100644 فالرأس ليس جاهزًا ولو
   مرّت الاختبارات محليًا.
4. CI أخضر عدا توقيع القفل، ثم إعادة فحص المدقق، ثم توقيع
   المالك لـ`kernel.lock` بعد تجميد الكود.

حارس محلي `test_rule_documented_and_local_index_mode` في
`tests/test_audit_ed8.py` يفشل إن غابت هذه القاعدة من هذه
الوثيقة أو تغير وضع `release-check.sh` في فهرس git المحلي
عن 100755. نُفّذت خطوة المالك: المنشور 100755 منذ `bee9074`
وأُغلق S-02 على المنشور (الإصدار 9).

## مصحح (W-01): الـworkflow مدفوع باسم `ci` منذ `411b8c9` — ودلتا الفرع دُفعت أيضًا

القول السابق «دفع workflow معلّق» متقادم ومصحح هنا: ملف
`.github/workflows/training.yml` مدفوع باسم `ci` منذ `411b8c9`
(سلف `main` بقياس المدقق على المنشور، جولة 17 Y-1؛ تصنيفه في
`docs/COMMIT_MAP.md` ‏`ancestor-declared`)
(بلا ترقية pip، خطوتا `verify_roadmap.py` و
`verify_roadmap_v3.py` غير الحاجبة الموثقة N-05)، وكان CI عليه أخضر
عندئذٍ (لقطة تاريخية 2026-12-28) على `main` عند
`99dc340`. ودلتا الفرع التي كانت محلية فقط
(L-08 قراءة المفتاح من env، L-09 تخطي تشغيل المجموعة مرتين،
بوابة التغطية) **دُفعت**: الفرع المنشور عند `c04a5b7` وCI تشغيل
52455305005 أخضر عليه على 3.11 و3.12 و3.13، وبوابة
`--fail-under=70` منشورة في الـworkflow. كانت الدلتا تحتاج
صلاحية `workflows` عند المالك لأن التكامل لا يملكها، وكانت
L-08/L-09 مفتوحة على المنشور قبل دفعها؛ لم تعد معلّقة.
التعديلات الثلاثة أدناه سجلّ ما نُفّذ في الدلتا المدفوعة،
لا خطوات دفع معلّقة:

1. **L-08 — لا حقن متغير داخل نص shell/python (نُفّذ في الدلتا
   المدفوعة)**: خطوة مطابقة المفتاح كانت تستعمل
   `${{ vars.KERNEL_LOCK_PUBKEY }}` داخل `test -n "..."` وداخل
   سلسلة `python -c`؛ صار جسم `run:` في المنشور يقرأ متغير
   البيئة المعلن في `env:` فقط:

   ```yaml
        run: |
          test -n "$UAOXXX_PINNED_KERNEL_KEY_HEX"
          PYTHONPATH=src python -c "import os,sys,uaoxxx.kernel_lock as k; sys.exit(0 if k.PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX==os.environ['UAOXXX_PINNED_KERNEL_KEY_HEX'] else 1)"
   ```

2. **L-09 — لا تشغيل المجموعة مرتين (نُفّذ في الدلتا المدفوعة)**:
   في خطوة `Release check` المنشورة البيئة
   `RELEASE_CHECK_SKIP_UNIT_TESTS: "1"`
   (السكربت المحلي يدعمها ويعلن التخطي صراحة لا نجاحًا) لأن
   خطوة Coverage التالية تشغّل المجموعة كاملة تحت التغطية
   وتفشل CI عند أي فشل اختبار.

3. **N-14 — عتبة تغطية (منشورة)**: سطر التغطية الأخير في
   الـworkflow المنشور هو
   `python -m coverage report --fail-under=70` (بوابة انحدار
   دون إجمالي CI المقاس ~80% على `c04a5b7`، لا ادعاء
   جودة) واسم الخطوة
   `Coverage (gated at floor, audit __25 M-05)`. عتبة خاصة
   بـ`cli.py` وحدها (44% عند المدقق على `341aa48`) غير
   موجودة؛ ضعف تغطية `cli.py` باقٍ مفصحًا رغم البوابة.

بعد دفع الدلتا: L-08/L-09 مطبقان على المنشور، وبوابة
`--fail-under=70` حاجبة في CI المنشور (ضعف `cli.py` نفسه
باقٍ، N-14 بمعنى جودة التغطية لا بمعنى غياب البوابة)، وCI
الفرع المنشور `c04a5b7` أخضر بتشغيل 52455305005 كما أعلاه
(وCI `main` عند `99dc340` عندئذٍ أخضر أيضًا، لقطة تاريخية). كتلة اللصق القديمة في «الخطوة 2» أدناه
**متقادمة ولا تُلصق** (اسم `training-loop` وترقية pip فيها)؛
هي سجل تاريخي لما نُفّذ في 2026-12-26 فقط.

نفّذ المالك الخطوتين أدناه على GitHub في 2026-12-26: حُذف
`web/index.html` المكرر (commit bf75dc7) ولُصق workflow المحدّث
(commit 9c39b9d)، وتحقّق الوكيل من المنشور مباشرة. مع ذلك بقي
main أحمر في CI للمرة الثالثة (إعادة التدقيق الرابعة R4-3):
أرقام الوثائق المنشورة كانت قديمة (9009 بدل 9016) ففشلت خطوة
«Doc numbers match the tree» قبل الاختبارات، وبت تنفيذ
`release-check.sh` على المنشور 100644 لأن snapshot push لا يحفظ
file modes — تصحيح الإصدار 8 (S-02): قول سابق هنا إنها ليست
خطوة مالك متجاوَز؛ اختبار `test_script_present_executable_collects_failures`
يشترط البت، فإعادته على المنشور خطوة مالك وفق قاعدة أعلى
الوثيقة، وإن كانت الاستدعاءات الرسمية `bash release-check.sh`
لا تحتاج البت للتشغيل.
إصلاح R4-3 في الشجرة تاريخي؛ توقّع CI أخضر الوارد هنا سابقًا
لم يتحقق على رؤوس لاحقة (الإصدار 8: أربعة فشلات على
`e4ac68d`)، والحكم لتشغيل CI الفعلي وإعادة فحص مستقلة، لا
لهذا النص.

النص أدناه سجلّ لما نُفّذ.

## الخطوة 1: حذف `web/index.html` المكرر
على GitHub: افتح `web/index.html` ← أيقونة الحذف (Delete file) ←
Commit. المصدر الوحيد الباقي: `src/uaoxxx/web/index.html`.

## الخطوة 2: لصق workflow المحدّث
على GitHub: افتح `.github/workflows/training.yml` ← Edit ← احذف
المحتوى كاملًا والصق النص التالي حرفيًا ← Commit. هذا يشغّل
`bash release-check.sh` ويثبّت الاعتماديات من
`requirements-dev.txt` (لا `pip install cryptography` غير مثبّت).

```yaml
name: training-loop
# Safe CI, stated exactly (audit H-13/M-12/L-10/L-11): on each Python in
# the matrix this installs the PINNED dependencies, checks the doc
# numbers against the tree, verifies the LOCAL artifacts/hf weights
# manifest + bundle signature, runs release-check.sh (full tests +
# kernel.lock verify + CLI demo + benchmark smoke), then re-runs the
# suite under coverage and reports it (reported, not gated on a
# threshold). It does NOT run the training pipeline, generate a signing
# key, use any secret (HF_TOKEN is not exposed), or upload anything;
# published HF state is therefore NOT verified here, and latest/
# weights have no local copy to byte-check (see
# scripts/verify_local_artifacts.py). Uploads stay a manual,
# owner/parent step.
#
# NOTE: this file is updated locally; pushing .github/** needs the
# workflows permission the parent integration does not have, so the
# owner must push it (docs/AUDIT_REMEDIATION.md, comprehensive audit).
on:
  workflow_dispatch:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
concurrency:
  group: ci-${{ github.ref }}
  cancel-in-progress: true
jobs:
  test:
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        python-version: ["3.11", "3.12", "3.13"]
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: ${{ matrix.python-version }}
          cache: pip
          cache-dependency-path: |
            requirements.txt
            requirements-dev.txt
      - name: Install pinned dependencies
        run: |
          python -m pip install --upgrade pip
          python -m pip install -r requirements-dev.txt
      - name: Doc numbers match the tree
        run: PYTHONPATH=src:. python scripts/update_doc_numbers.py --check
      - name: Verify local weights manifest and bundle signature
        run: PYTHONPATH=src:. python scripts/verify_local_artifacts.py
      - name: Release check (tests + kernel.lock + demo + benchmark smoke)
        run: bash release-check.sh
      - name: Coverage (reported, not gated)
        run: |
          PYTHONPATH=src:. python -m coverage run \
            --source=src/uaoxxx,training -m unittest discover -s tests
          python -m coverage report
```

## خطوات مالك أخرى قائمة (لا تحجب CI)
- فرع `uaoxxx-patch-1`: حُذف بقرار المالك 2026-12-26.
- سر `HF_TOKEN`: باقٍ بقرار المالك (الـworkflow لا يحتاجه).
- الترخيص: حُسم مغلقًا (`LICENSE` في `abafe7f`، بت تنفيذ release-check.sh كان مضبوطًا على GitHub آنذاك — تنبيه إصدار 8: snapshot push لا يحفظ البت وإدراج الملف يعيده 100644 حتى مع تغيير جوهري؛ القاعدة أعلى الوثيقة). حماية الفرع/توقيع الالتزامات
  (حماية الفرع غير متاحة لمستودع خاص بلا خطة Pro حسب التدقيق).
- مصير `latest` المرفوض ببوابة المشروع، وإعادة قياس الدورات 4–6،
  وبيانات إنتاج حقيقية.

## خطوة مالك: توقيع kernel.lock (تاريخي + متكرر عند كل تغيير نواة)

**حالة محدثة (F-26 + تصحيح T-02):** وقّع المالك القفل
(`7d4afe6`) ودُمج وضُبط `vars.KERNEL_LOCK_PUBKEY` والـworkflow
مدفوع — النص أدناه عن فرع `kernel-lock-signing` تاريخي.
وفرع `audit-r7-remediation` المنشور عند `c04a5b7` موقّع من
المالك أيضًا وCI عليه أخضر (52455305005؛ 709 اختبارات،
`skipped=1` على 3.11 و3.12)، فلا إعادة توقيع معلقة لقفل
`c04a5b7`؛ `kernel.lock.sig` متعقَّب في `main` والفرع
المنشورين (blob `8c51487`) وغير المتعقَّبة نسخة محلية فقط
في شجرة المنفّذ (P11-03)، وهو قيد نطاق محلي. القاعدة المتكررة باقية: كل معالجة لاحقة
تغيّر ملفات النواة تُبطل التوقيع وتعيد توليد `kernel.lock`
بلا توقيع صالح حتى يعيد المالك التوقيع بالخطوات نفسها.
لا يوقّع Kai ولا يمسك المفتاح أبدًا.

على الفرع المحلي `kernel-lock-signing` صار الإقلاع الرسمي يشترط
توقيعك Ed25519 على `kernel.lock` في ملف منفصل `kernel.lock.sig`
(مفتاح عام مثبّت في الكود `PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX`).
القفل على ذلك الفرع التاريخي كان مُعاد توليده و**غير موقّع
بعد** عمدًا عندئذٍ، فكانت `verify-lock` و`release-check.sh`
وCI حمراء متوقعًا حتى التنفيذ (لقطة تاريخية؛ لا تصف الفرع
المنشور `c04a5b7` الموقّع الأخضر أعلاه):

1. على الفرع: `PYTHONPATH=src python -m uaoxxx.cli sign-lock
   kernel.lock --key <مسار PEM الخاص بك>` — كلمة المرور تُقرأ
   بـgetpass فقط (لا argv ولا متغير بيئة)، والأمر يرفض التوقيع
   إن لم تطابق البصمة ملفات النواة الحالية أو لم يكن المفتاح
   هو المثبّت في الكود.
2. Commit لملف `kernel.lock.sig` الناتج على الفرع.
3. في GitHub: Settings ← Secrets and variables ← Actions ←
   Variables: أنشئ `KERNEL_LOCK_PUBKEY` بقيمة المفتاح العام
   المثبّت في الكود (مفتاح عام، ليس سرًا)؛ خطوة CI تفشل إن
   كان فارغًا أو مختلفًا عن ثابت الكود، وخطوة فحص الإصدار
   تستعمله عبر `UAOXXX_PINNED_KERNEL_KEY_HEX`.
4. ادفع `.github/workflows/training.yml` المحدّث على الفرع
   (صلاحية workflows عندك لا عند التكامل).

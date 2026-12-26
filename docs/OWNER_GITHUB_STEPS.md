# خطوات المالك على GitHub — الحالة الواقعية (R4-3)

نفّذ المالك الخطوتين أدناه على GitHub في 2026-12-26: حُذف
`web/index.html` المكرر (commit bf75dc7) ولُصق workflow المحدّث
(commit 9c39b9d)، وتحقّق الوكيل من المنشور مباشرة. مع ذلك بقي
main أحمر في CI للمرة الثالثة (إعادة التدقيق الرابعة R4-3):
أرقام الوثائق المنشورة كانت قديمة (9009 بدل 9016) ففشلت خطوة
«Doc numbers match the tree» قبل الاختبارات، وبت تنفيذ
`release-check.sh` على المنشور 100644 لأن snapshot push لا يحفظ
file modes — ليست خطوة مالك متبقية ولا يُطلب ضبطه يدويًا؛ كل
الاستدعاءات الرسمية `bash release-check.sh` ولا تحتاج البت.
إصلاح R4-3 في الشجرة (أرقام مولّدة من الشجرة كما ستُنشر وفحصها
داخل release-check، واختبار M-15 يتحقق من الاستدعاءات الرسمية
وقابلية التنفيذ محليًا بدل اشتراط بت لا يصل بالدفع) — يصبح CI
أخضر متوقعًا بعد دفع الأب لهذه الشجرة، والحكم لتشغيل CI الفعلي
وإعادة فحص مستقلة، لا لهذا النص.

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
- الترخيص: حُسم مغلقًا (`LICENSE` في `abafe7f`، بت تنفيذ release-check.sh مضبوط على GitHub — تنبيه: snapshot push لا يحفظ البت، فلا تدفع release-check.sh نفسه دون تغيير جوهري). حماية الفرع/توقيع الالتزامات
  (حماية الفرع غير متاحة لمستودع خاص بلا خطة Pro حسب التدقيق).
- مصير `latest` المرفوض ببوابة المشروع، وإعادة قياس الدورات 4–6،
  وبيانات إنتاج حقيقية.

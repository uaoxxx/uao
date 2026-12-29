# خطة فصل المستودعات (تحليل فقط — لا حذف، لا لمس src/)

عولج، بانتظار تحقق مستقل. هذه خطة وجرد، **ليست تنفيذ فصل**:
لم يُحذف ملف، ولم يُلمس `src/` في هذا القسم، ولم يُدفع شيء
إلى `uao-doc`/`uao-map`. الترتيب الملزم (التوجيه قسم 2):
مقارنة، ثم فك ارتباط، ثم حذف — والحذف PR واحد لاحق بموافقة
المالك بعد دمج دفعة القسم 1.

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

## الجرد (sha256 لشجرة التزام R-10 هذا)

أُعيد توليده عند الرأس الحالي (المصدر `dd03d4b` ثم إعلان
R-04 في `4dc65a2`، وأرقام وثائق مولّدة بعد اختبار R-10؛
الجرد السابق عند `3b7544a` كان قديمًا بأربعة اختلافات عند
الرأس). يُعاد توليده بـ`python scripts/repo_split_inventory.py`
ويُتحقق بـ`python scripts/repo_split_inventory.py --verify`
(يطبع `0 mismatches` إن طابق الجرد الشجرة في sha256 والوجهة
والقرّاء معًا). عمود القرّاء: ملفات شيفرة/سير عمل تذكر
**المسار الكامل** للملف (بصيغة `/` أو مكوّنات `join`/`Path`
مقتبسة، بحدّ اسم قبل المكوّن الأول؛ لا الاسم وحده — قرّاء
README بالإيجابيات الكاذبة من ملفات بنفس الاسم أُصلحوا في
R-10 باختبار يفشل قبل وينجح بعد؛ عيّنة محسوبة، لا ادعاء
اكتمال دلالي) — كل قارئ في tests/scripts/.github يجب فك
ارتباطه قبل حذف ملفه (قسم 2.3). تعليقات `src/` التي تذكر
وثائق تبقى كما هي؛ `src/` لا يُعدَّل للفصل.

| الملف | sha256 | الوجهة | قرّاء (شيفرة/CI) |
|---|---|---|---|
| `CHANGELOG.md` | b64905d6991479417e5724c8021f310ba347cd146efb15876420cc75f0273096 | uao-doc | tests/test_directive_stage1.py,tests/test_docs_measurement_sec11.py |
| `DELIVERY.md` | 2f3ebfec20f95adb68f3af4a5b61d22b4088ba3e2c9f1c569167ec688a8a0b24 | uao-doc | scripts/update_doc_numbers.py,tests/test_audit_ed8.py,tests/test_docs_measurement_sec11.py,tests/test_reaudit_r6.py |
| `LEARNING.md` | d9b455e1241ac728ae5b45fe200eae14980df66a2cc40157687e2293a8770db5 | uao-doc | - |
| `METRICS.md` | 3cf897e61f7e5b1c5d48d23d5c5099dd3170354613b994506fd85191d001e256 | uao-doc | scripts/benchmark.py,scripts/update_doc_numbers.py,src/uaoxxx/gateway.py,tests/test_docs_measurement_sec11.py |
| `MILESTONES.md` | 47c881aff121b217eee7c5b2a2c10c17d293e9b95b51226abb0a2c776de24ca5 | uao-map | scripts/repo_split_inventory.py |
| `OWNER_QUESTIONS.md` | 7298094652a156a0a63e0a36b0ca5195547a9447bddf7ba0d9e8b69cc1e83e3f | uao-map | scripts/repo_split_inventory.py,tests/test_directive_stage1.py |
| `PROGRESS.md` | d7a1b5a04015b13c50b607695a398ae03ec3d7cd09c6541ae670107d7b5c44fa | uao-doc | tests/test_audit25.py,tests/test_docs_measurement_sec11.py |
| `README.md` | 28cd6dffdb75ffec724df9b6f1a412273f8723095e6d9a5bd89bef4a2db14e66 | uao (short, rewritten) | scripts/repo_split_inventory.py,tests/test_audit_comprehensive_runtime.py,tests/test_audit_ed8.py,tests/test_audit_section9.py,tests/test_directive_stage3.py,tests/test_reaudit_r6.py |
| `SECURITY.md` | aafbd1eba624c790f23388c01fd0f9dbe4b5032f69507f7c10c3907cbacefe3f | uao-doc | src/uaoxxx/kernel_lock.py,src/uaoxxx/shell.py,tests/test_directive_stage1.py,tests/test_reaudit_r6.py |
| `STATUS.md` | cd572019050e969775e6e3e2b9beefa1b3f37af10c65aaac754d8c1b92e83ef7 | uao-doc | scripts/update_doc_numbers.py,tests/test_audit_ed8.py,tests/test_audit_section10.py,tests/test_audit_section11.py,tests/test_docs_measurement_sec11.py |
| `docs/ADVERSARIAL_AUDIT_2026-12-25.md` | eee475e31d6140b5e1aaf0a83d100776eb1fc61857eaeb26805dc4425ba60859 | uao-doc | - |
| `docs/ARCHITECTURE.md` | 303cf0e4b2795d692c9a9a814efb29be98f0fc79f2ae5d55da004ec2acc7e5d5 | uao-doc | tests/test_audit_section11.py |
| `docs/AUDIT_REMEDIATION.md` | dd1e05747983814fe5b7672c84c35a749e07d39f6a6efc359c000d09f9ce03ca | uao-doc | scripts/update_doc_numbers.py,src/uaoxxx/approvals.py,src/uaoxxx/delegation.py,src/uaoxxx/ipc.py,src/uaoxxx/kernel.py,src/uaoxxx/learning.py,src/uaoxxx/policy.py,src/uaoxxx/store.py,tests/test_audit_ed8.py,tests/test_audit_f_remediation.py,tests/test_audit_section11_security.py,tests/test_docs_measurement_sec11.py |
| `docs/COMMIT_MAP.md` | 06bb3d2e4e8802bb7091b0949d67a807dd2db5ae072d1401d493c5a54a219d81 | uao-doc | - |
| `docs/CONTRADICTIONS.md` | d2bbfc6b0929897744bbafcaaca3574a95579581eaf9b449b05963c7da7f0235 | uao-doc | - |
| `docs/DESIGN_KERNEL.md` | 5b245a9cb6039fe69a0100fc99dfc5f9e0c376fb6fe694b8b9ac8f5556e6cd12 | uao-doc | - |
| `docs/DESIGN_LEARNING.md` | cc9390e3de173c4a2069448387f9b62ffd386ad69a3d1c95874125e847535cd6 | uao-doc | - |
| `docs/DESIGN_METRICS.md` | 51c30afdb507980a6bdf1ef829e519caedfe8359b11abc92f86f030a096e3446 | uao-doc | - |
| `docs/DESIGN_SHELL.md` | b47223f6e58db65b19871d9a4c7e6eacc85c94480b41842a744ef31fc990b810 | uao-doc | tests/test_docs_measurement_sec11.py |
| `docs/GAPS.md` | 759ec6e29948025f9d3718184b533b4abd57290d08fa76f9d02cca551131caeb | uao-doc | src/uaoxxx/policy.py,src/uaoxxx/store.py,tests/test_directive_stage1.py,tests/test_docs_measurement_sec11.py |
| `docs/GATES.md` | e90c3a9bc5b942360fdaf2bb2259f5f4b458d48fd963f1b64049ebd694c8cb5a | uao-map | .github/workflows/training.yml,scripts/measure_stage3.py,scripts/repo_split_inventory.py,scripts/verify_roadmap.py,scripts/verify_roadmap_v3.py,src/uaoxxx/contracts.py,tests/test_directive_stage3.py,tests/test_directive_stage4.py,tests/test_docs_measurement_sec11.py |
| `docs/LEARNING_AND_EVOLUTION.md` | 550320cb62d05d5a1beefc6ea9fd046bcb62bbba564ebd9fa066e19658d3b06c | uao-doc | - |
| `docs/M0_OWNER_SIGNOFF.md` | 57f5f1c175025311e9bf7162fa71e39bae4f08a44654d3e1e490ede7204e793d | uao-map | scripts/repo_split_inventory.py,tests/test_directive_stage3.py |
| `docs/M0_PACKAGE.md` | 7e93d0b860c40877e60a19944241bf94ee8e635f8e30e0ebdd523ff4ef9668ba | uao-map | scripts/repo_split_inventory.py |
| `docs/OWNER_GITHUB_STEPS.md` | d680cec56d201cfbc2850edb6bf2756a2751967675171c1d67251e14df6f64fb | uao-doc | tests/test_audit_comprehensive_runtime.py,tests/test_audit_ed8.py,tests/test_docs_measurement_sec11.py |
| `docs/REVIEW_LOG.md` | 1ada0bf5e59057d748597b9538eb7165d9905cb5e2412d3f3218c0754e9bf2a9 | uao-doc | - |
| `docs/ROADMAP.md` | e056eb33e3acd7c955f470895eae13806525ec67a6f7b860e7eedf98697edf7e | uao-map | scripts/repo_split_inventory.py,tests/test_directive_stage3.py,tests/test_docs_measurement_sec11.py |
| `docs/TEST_PROGRAM.md` | 3599439c01bd7d061047d8c704536a5d2c2fed58e64db280abf9cd8d0303122d | uao-doc | tests/test_docs_measurement_sec11.py |
| `docs/V3_CONFLICTS.md` | 9aa9b544026c524cee6f6c3754abcdea0524ba906e18a733a3910246c1a2dd10 | uao-map | scripts/repo_split_inventory.py,scripts/verify_roadmap.py,src/uaoxxx/contracts.py,tests/test_directive_stage2.py,tests/test_directive_stage3.py |
| `docs/adr/ADR-001.md` | d9cd501ebd67be5a9dd8a47ec5fa424cff20445dc649af7b692b8ab437c08758 | uao-map | tests/test_docs_measurement_sec11.py |
| `docs/adr/ADR-002.md` | e903b8d279810b806e8a83d027a8f99dd862dd3f558a0f4d47697ac563c52196 | uao-map | - |
| `docs/adr/ADR-003.md` | 7afd13bea38af1a1e57050c8000070c14f2a0887fed704825110d74f984f5f8a | uao-map | - |
| `docs/adr/ADR-004.md` | 0ad4e129cdc04b7f416968b9822854df957b846433835b2cafbca70748a9ea0d | uao-map | - |
| `docs/adr/ADR-005.md` | 50e8c28e3ed24b5d4498b93813ba08b8c0c5af41959b16f3f2b6279eb364b98f | uao-map | - |
| `docs/adr/ADR-006.md` | 43cacfc0cc43743e20e8615867d6db756ea582b5adb3784e65aa81e5d8af3048 | uao-map | - |
| `docs/adr/ADR-007.md` | f481d7ebe33307a29b11f438a6009043af0a7039399a12cee77fc4ea0ab728d0 | uao-map | - |
| `docs/adr/ADR-008.md` | f512935bf56d3e2c839b9a2f6671721cb2d6714bc4cb97f8e925a7a34f9ddc79 | uao-map | - |
| `docs/adr/ADR-009.md` | 3aff8de57fc0805ac0179fe1a81395604481e290850b9b5ee17e5a1592a8f5b0 | uao-map | - |
| `docs/adr/ADR-010.md` | 8a8f851d4e3f608e70ad87adecece4bf3d4a1f991087e9990872bff2d09339c8 | uao-map | - |
| `docs/adr/ADR-011.md` | 70dae640f653e62e64974733a171ca27c39bce15d3a8e840e543a747dc510f26 | uao-map | - |
| `docs/adr/ADR-012.md` | 6bf7a8141c55dbfcd34f128f7cbee4db18f8eb1fa91086ad4eb54eadfb72d063 | uao-map | - |
| `docs/cards/model-dataset-card-addendum.md` | 9e54b18548470005369d45616757173a255df875bc091a3c558c42310815c380 | uao-doc | tests/test_directive_stage3.py |
| `docs/golden/gs-v1.0-draft.manifest.json` | 21890ff109e33623d698866d87660f23fb2a0bef066667e7ebec166e3fd45741 | uao-map | tests/test_directive_stage3.py |
| `docs/measurements/stage3-measurements.json` | 5a490a43b26893b1381d97d247fc39af3b24c45e2c4846d65d86772f7fafcbba | uao-doc | scripts/measure_stage3.py |
| `docs/measurements/stage4-measurements.json` | 98b191087980a54ac319a2ebf13ce2f228def23beacbe791e5c1e557037c3ee4 | uao-doc | scripts/measure_stage4.py,tests/test_audit_ed11.py,tests/test_docs_measurement_sec11.py |
| `infra/README.md` | c75645d8d5d41fb6fc8eb198ec9319992807b2a8622a3c7b9b42143e61a423db | uao-doc | tests/test_reaudit_r6.py |
| `infra/containers/README.md` | 1c2c3729b975d20bde06a830812c5301f4f3ad118329652da696dd02b1733d28 | uao-doc | - |
| `infra/ha/README.md` | b29c5500069b9e0c9a179de5d808b625fdba3544ba3b8a4d2546b565f5031830 | uao-doc | tests/test_docs_measurement_sec11.py |
| `infra/idp/README.md` | 5ccc5040360fe8c1280a9e98aade809a3316af5dc41f9ad934afbace7044a162 | uao-doc | tests/test_docs_measurement_sec11.py |
| `infra/kms/README.md` | 0bee17292a5e10b66316c15141ae556b82f662e5ca057b9bc22d8dd6d2515583 | uao-doc | tests/test_docs_measurement_sec11.py |
| `training/OPERATIONAL.md` | 0d01f8edea6117ee12bacb7da1e1da21abca5f85229a3cfc7144e9ca1bb0ff32 | uao-doc | - |
| `training/README.md` | 1437eb2aca9d3bc3992322e150e745ae635850365af4ea91df4e0afdd3fa940f | uao-doc | - |

## فك الارتباط المطلوب قبل أي حذف (قسم 2.3)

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

## قرار مالك معلّق (قسم 2.5)

`uao` عام و`LICENSE` احتكاري سري يفترض مستودعًا خاصًا —
تناقض قائم. قرار المالك: خاص أم تغيير ترخيص. حتى يقرر،
لا يُنقل إلى `uao` شيء من المستودعين الخاصين، ولا حذف هنا.

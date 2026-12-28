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

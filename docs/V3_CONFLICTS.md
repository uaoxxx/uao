# تعارضات المصطلحات والحالات مع v3 (S-04) — جدول صريح لا ترجمة صامتة

المرجع الملزم: حزمة `uaoxxx-roadmap-v3` كما ثُبّتت عقودها في
`contracts/v3/` (بصمات في `PINNED.json`). هذا الجدول هو الحكم عند
أي اختلاف لفظي بين الكود الحالي وv3: **لا يُقرأ أي مصطلح محلي
بمعنى v3 إلا كما في عمود «الحكم»**. إعادة تسمية الكود إلى معاني
v3 تغيير دلالي يمسّ ملفات نواة موقّعة القفل وبيانات منشورة؛ لم
يُنفَّذ في مرحلة 3، والتعارض مُعلن بدل إخفائه.

## 1. مستويات حوكمة التعلم: L0/L1/L2 محليًا ≠ L-0/L-1/L-2 في v3

| المحلي (الكود) | معناه الفعلي | v3 | معناها | الحكم |
|---|---|---|---|---|
| `L0` | قيد دستوري؛ `relax` مرفوض دائمًا (`learning.py:MonotonicSafety`) | `L-0` | تحسين ترتيب/تشخيص آلي بلا أثر أمني، TTL ≤ 24h (86400s)، ≤ 5 نشطة غير مُراجعة، محظور في Cold-Start | **تعارض تام في المعنى**: المحلي أشدّ ما يكون، وv3 أخفّ ما يكون. لا تقرأ `L0` كـ`L-0` أبدًا |
| `L1` | حارس مشتق: تشديد حر، وإرخاء بتوقيع إنسان واحد + replay | `L-1` | حراس تقييدية/اختبارات/ضبط مهل أو أي درس Cold-Start: توقيع بشري واحد مختلف عن المقترح | تقارب جزئي؛ الإرخاء المحلي بـL1 **أوسع** من v3 (v3 يحصر الإرخاء في L-2) |
| `L2` | إرخاء حارس مشتق: replay + توقيعا إنسانين مختلفين | `L-2` | `relax_derived_guard`/نقل بين بيئات/عتبات خطر: 2-of-N + نافذة كناري | الأقرب؛ ينقص المحلي: نافذة الكناري، وحصر النقل/العتبات، وبرهان AST/SMT |
| — (لا مقابل) | لا تفعيل آلي مؤقت أصلًا | `L-0` + TTL/سقف 5 | — | غائب محليًا؛ لا يُدّعى |
| — (لا مقابل) | لا Cold-Start (أول 1000 عملية، replay ≥200، حظر L-0) | Cold-Start | — | غائب محليًا |

## 2. حالات دورة الحياة

| الكيان | المحلي | v3 | الحكم |
|---|---|---|---|
| سجل تعلم | `candidate/shadow_replayed/approved/active/revoked/rejected` | `CANDIDATE/VERIFIED/ACTIVE/REJECTED/REVOKED/EXPIRED` | لا `VERIFIED` ولا `EXPIRED` محليًا؛ `shadow_replayed/approved` محليتان بلا مقابل v3. `learning-record` **خارج M1** صراحة |
| تحوّر غلاف | `proposed/active/rejected` فقط، تبديل فوري بلا VERIFIED/APPROVED/ROLLED_BACK ولا Blue-Green drain | `PROPOSED/VERIFIED/APPROVED/ACTIVE/REJECTED/ROLLED_BACK` + cutover ≤5s + drain حتى 3600s | `shell-mutation` **خارج M1** صراحة؛ التبديل المحلي قياسه في METRICS/GATES لا ادعاء Blue-Green |
| inbox قدرة | `proposed/discovered/quarantined/inspected/tested/approved/activated` | `DISCOVERED/QUARANTINED/INSPECTED/TESTED/APPROVED/ACTIVE` (+SUSPENDED/REVOKED) | `proposed` مرحلة محلية إضافية (بذرة R2/R3) تُصدَّر `DISCOVERED`؛ `activated`=`ACTIVE`؛ لا SUSPENDED/REVOKED محليًا |
| أثر/نتيجة | `proposed/approved/executed/denied/unknown_outcome/reconciled` | `unknown_outcome` ثم `CONFIRMED_EXECUTED/CONFIRMED_NOT_EXECUTED/COMPENSATED` | لا COMPENSATED محليًا؛ المصدِّر يرفض غير المنفّذ/المُصالَح |
| هوية فاعل | `human/machine/institution/state/agent/service` | `human/workload/device/organization_quorum` | machine/agent/service→workload، institution/state→organization_quorum (فقد تمييز معلن)؛ لا device محليًا |
| سياق غلاف | أسماء حزم بلا نضوج | `DRAFT/OBSERVING/CALIBRATED/MATURE` | غائب محليًا |

## 3. TTL والمهل

| البند | v3 | المحلي | الحكم |
|---|---|---|---|
| درس L-0 | TTL ≤ 86400s، انتهاء تلقائي، ≤5 نشطة | لا TTL لأي سجل تعلم؛ لا انتهاء تلقائي (`EXPIRED` غائبة)؛ سقوف ذاكرة 1000 قرار/نتيجة/سجل | تعارض/غياب معلن؛ درس `active` محلي لا ينتهي بزمن |
| `ttl_seconds` في العقد | 3600..31536000 إلزامي | لا حقل مقابل | سبب إضافي لخروج learning-record من M1 |
| موافقة/منح/نضوج | تفويض R2/R3 في Air-Gap: سؤال مفتوح 10 | سقف انتهاء 7 أيام لتوقيعات النضوج والمنح؛ نوافذ حداثة IPC/طلبات | محلي أضيق في النضوج/المنح؛ عمر التفويض نفسه بلا سقف v3 محسوم |
| تراجع درس | ≤ 1s ذري إلى bundle سابق | لا bundle دروس ولا تراجع ذري مقاس | لم يقس/غير مبني (GATES) |
| استرجاع دروس | ≤ 10ms فهرس Trie/Hash عند 100k | بحث خطي في سجلات ≤1000 | لم يقس عند مقياس v3 |

## 4. التعلم الحالي ليس تعلم v3 (S-05)

التعلم المنفّذ محليًا: سجلات تشديد/إرخاء بنطاق عملية + Shadow
Replay على قرارات مسجلة + نماذج لوجستية اقتراح/ترتيب فقط
(tighten-only، بلا `latest` معتمد، التشغيل بالقواعد). تعلم v3:
Typed Rule DSL بسبعة أنواع مغلقة + AST/SMT + Signed Lesson Store
+ Cold-Start + L-0/L-1/L-2 بمعانيها أعلاه + Golden Set موقّعة.
**لا واحد من مكوّنات v3 هذه مبني كما هو**؛ الوصف نفسه مكرر في
`README.md` وبطاقتي النموذج/البيانات و`docs/ROADMAP.md` حتى لا
يُقرأ أيٌّ منها ادعاء مطابقة v3.

## 5. التعريف المعياري (S-06)

التعريف الملزم هو تعريف v3 الهندسي: **نظام حوكمة سلطة وتنفيذ
تكيفي محكوم (Governed Authority & Adaptive Execution System)**
يفصل عملية سلطة مستقلة بثوابت دستورية ستة (INV-01..INV-06) عن
غلاف تنفيذي مرن، عبر عقود تشفيرية وحارس خروج. الاستعارات
البيولوجية («كائن حي»، «جهاز مناعي»، «DNA») تشبيهات تعليمية غير
معيارية بنص v3 نفسه، ولا يترتب عليها أي التزام. «لا مستخدم
محدد» قرار مالك قائم يخالف انحراف v3 نحو حالة مرجعية DevOps —
مسجل في OWNER_QUESTIONS بند 3 وADR مسودة، لا يُحسم هنا.

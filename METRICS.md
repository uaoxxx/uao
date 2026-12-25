# METRICS — مقاس محليًا فقط، والباقي أهداف غير مُتحققة

## مقاس فعليًا (هذه الآلة، in-process، mock adapter)
| مقياس | قيمة | عيّنة/حدود |
|---|---|---|
| زمن بوابة p95 | 0.216 ms (متوسط 0.193، max 2.422) | n=2000، mock محلي؛ **ليس** عند 10k نشط |
| إنتاجية بوابة | 3856 عملية/ث | نفس العيّنة، عملية واحدة |
| تبديل غلاف (تحوّر) | متوسط 0.603 ms، max 0.827 ms | n=18 تبديل سياق محلي |
| سياقات مدعومة | 6 | الهدف ≥10 غير محقق بعد |
| اختبارات | 182/182 تمرّ | unittest، بعد معالجة التدقيق |
| تغطية كود | 81% | coverage src+training، 4049 عبارة |
| سلامة تدقيق بعد الحمل | audit_ok=true، 2001 قيد | نفس benchmark |

إعادة القياس: `PYTHONPATH=src .venv/bin/python scripts/benchmark.py 2000`

## أهداف — غير مُتحققة (لا تُدّعى)
True Accept/Reject ≥99.9%؛ p95 ≤200ms عند 10 آلاف نشط؛ learning_rate ≥+10%/100؛
transfer ≥70%؛ retention ≥80%؛ config_accuracy ≥95%؛ critical_findings=0 (بلا
تدقيق خارجي)؛ detection ≤24h؛ SLA ≥99.9%؛ RPO ≤1min؛ RTO ≤5min؛
scale ≤5min/shrink ≤1min؛ سعة 10k وكيل/مليون قدرة/ألف موصل/20k استدعاء.
كلها تتطلب حملًا وإنتاجًا وزمنًا حقيقيًا (مراحل 5–7 في docs/ROADMAP.md).

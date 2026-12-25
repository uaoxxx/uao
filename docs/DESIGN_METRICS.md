# DESIGN_METRICS
لكل مقياس: تعريف، وحدة، عتبة هدف، حالة قياس. القاعدة: لا رقم بلا قياس وعيّنة.
المقاس محليًا فعلًا في METRICS.md (زمن بوابة، إنتاجية، تبديل غلاف، تغطية،
اختبارات). أهداف غير مقاسة تبقى «هدف — غير مُتحقق»: True Accept/Reject ≥99.9%،
p95 ≤200ms عند 10k نشط، learning_rate ≥+10%/100، transfer ≥70%، retention ≥80%،
contexts ≥10، config_accuracy ≥95%، SLA ≥99.9%، RPO ≤1min، RTO ≤5min،
scale ≤5min/shrink ≤1min، detection ≤24h. قياسها يتطلب حملًا/إنتاجًا/زمنًا
حقيقيًا (مراحل 5–7) ولا يُختلق في جلسة بناء.

# uaoxxx

كائن رقمي حيّ: نواة ثابتة لا تتغير بنيتها، غلاف مرن يتحوّل حسب البيئة، جهاز
مناعي يحكم، ذاكرة تدقيق، وقدرة على **التعلّم والتطوّر والتحوّر** (البُعد السابع).
**ليس له مستخدم محدد** — كل فاعل (إنسان، آلة، مؤسسة، دولة) يمرّ عبر العقد نفسه:
قدرة + سلطة مضيّقة + دليل. شامل، متعلم، مرن، قوي — بأرقام مقاسة لا بشعارات
(انظر `METRICS.md`؛ وما لم يُقس مكتوب أنه لم يُقس).

> الحالة: **0.1.0 ما قبل الإصدار**. v1.0.0 مؤجل حتى تدقيق خارجي (انظر `docs/CONTRADICTIONS.md`
> و`OWNER_QUESTIONS.md`). الترخيص: **مغلق، جميع الحقوق محفوظة** (قرار المالك 2026-12-26، انظر `LICENSE`).

## تشغيل سريع
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
# (pinned dependencies: requirements.txt runtime, requirements-dev.txt +coverage)
PYTHONPATH=src .venv/bin/python -m uaoxxx.cli demo
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests
bash release-check.sh
# (bash explicitly, portable either way. Correction, audit L-05: git
# DOES preserve the executable bit; the earlier claim otherwise was
# wrong. In the audited GitHub snapshot the file was 100644, so direct
# execution failed there; locally it is now 100755 in the git index and
# a push will preserve that.)
UAOXXX_API_TOKEN=<token> PYTHONPATH=src .venv/bin/python -m uaoxxx.cli serve --port 8765
# token via environment only, never argv
# واجهة عربي/إنجليزي على http://127.0.0.1:8765
```

## البنية
`src/uaoxxx/` نواة (مقولات خمس، بوابة 11 خطوة كما في `gateway.py`:
مصادقة، مصدر سلطة، فحص replay/unknown، حزمة سياق، inbox قدرات، سياسة،
حدود تراكمية، موافقة، حجز مرة واحدة، تنفيذ، دليل+تدقيق+تعلّم؛ سياسة،
موافقات، تفويض مضيّق، unknown_outcome، تدقيق+مرساة، inbox،
Ed25519/SSHSIG تحقق فقط، IPC موقّع) +
غلاف (محوّلات، سياقات، مجالات، تعلّم، تحوّر) + تعلّم/تطوّر + CLI/API/Worker.
الوثائق في `docs/`، البنية التحتية (تعريفات غير مختبرة) في `infra/`.

> حدّ صريح: النماذج **اقتراح/ترتيب فقط** والنواة تقرر. بعد إعادة
> قياس الدورات 4–6 (2026-12-26) لم تجتز أي حزمة بوابة الترقية
> المعلنة، ف**لا `latest` معتمد** (أُزيل محليًا بسجل موقّع) ووقت
> التشغيل قواعد بسبب "no published latest weights". أي `latest`
> مستقبلي لا يُعلن إلا باجتياز البوابة وبعد تحقق manifest
> الموقّعة وبصماتها والمفتاح المثبّت. التفاصيل:
> `docs/AUDIT_REMEDIATION.md`.

# uaoxxx

كائن رقمي حيّ: نواة ثابتة لا تتغير بنيتها، غلاف مرن يتحوّل حسب البيئة، جهاز
مناعي يحكم، ذاكرة تدقيق، وقدرة على **التعلّم والتطوّر والتحوّر** (البُعد السابع).
**ليس له مستخدم محدد** — كل فاعل (إنسان، آلة، مؤسسة، دولة) يمرّ عبر العقد نفسه:
قدرة + سلطة مضيّقة + دليل. شامل، متعلم، مرن، قوي — بأرقام مقاسة لا بشعارات
(انظر `METRICS.md`؛ وما لم يُقس مكتوب أنه لم يُقس).

> الحالة: **0.1.0 ما قبل الإصدار**. v1.0.0 مؤجل حتى تدقيق خارجي وقرار ترخيص
> المالك (انظر `docs/CONTRADICTIONS.md` و`OWNER_QUESTIONS.md`). لا LICENSE بعد عمدًا.

## تشغيل سريع
```bash
python3 -m venv .venv && .venv/bin/pip install cryptography coverage
PYTHONPATH=src .venv/bin/python -m uaoxxx.cli demo
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests
bash release-check.sh
# (bash explicitly: the snapshot push to GitHub does not preserve the
# executable bit, so ./release-check.sh may be permission-denied there;
# the bit is set in the local git tree, N-08)
UAOXXX_API_TOKEN=<token> PYTHONPATH=src .venv/bin/python -m uaoxxx.cli serve --port 8765
# token via environment only, never argv
# واجهة عربي/إنجليزي على http://127.0.0.1:8765
```

## البنية
`src/uaoxxx/` نواة (مقولات خمس، بوابة 6 خطوات، سياسة، موافقات، تفويض مضيّق،
unknown_outcome، تدقيق+مرساة، inbox، Ed25519/SSHSIG تحقق فقط، IPC موقّع) +
غلاف (محوّلات، سياقات، مجالات، تعلّم، تحوّر) + تعلّم/تطوّر + CLI/API/Worker.
الوثائق في `docs/`، البنية التحتية (تعريفات غير مختبرة) في `infra/`.

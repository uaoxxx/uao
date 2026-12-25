# حلقة التدريب المشتركة — المنسّق + النموذج الداخلي

- **النواة لا تُدرَّب** ولا أوزان لها. المنسّق (`orchestrator_ranker`) والنموذج
  الداخلي (`domestic_model` + context adapters) يقترحان ويرتّبان فقط؛ النواة تقرّر.
- دورة واحدة: جمع seed موسوم ← تجميد dataset ببصمة sha256 وتوقيع Ed25519
  (المفتاح الخاص خارج المستودع، لا يُلتزم أبدًا) ← تدريب الاثنين على نفس
  اللقطة ← تقييم (Monotonic Safety / Replay / Held-out / Bias / Alignment)
  ← مرشحون في `artifacts/hf/model/{orchestrator,domestic_model}/candidates/`
  + manifests موقعة + anchor proof.
- **لا ترقية `latest/` من خط الأنابيب أبدًا** — تتطلب موافقة svvvuy أو إعفاء مالك موثقًا لهذه المراحل، وينفّذها الأب/المالك (`pipeline.promote_to_latest`).
- الرفع: `python -m training.upload_hf` (dry-run) و`--execute` مع `HF_TOKEN`
  من البيئة فقط. بلا توكن يفشل مغلقًا.
- بيانات الدورة الأولى seed اصطناعية حتمية موسومة — ليست بيانات تشغيل حقيقية.
- الدورة 2 (`python -m training.pipeline 2`): 900 سيناريو فعلي عبر
  ToolGateway/النواة (`kernel_scenarios.py`) ونتائجها من سجل التدقيق —
  kernel-generated outcomes، ليست بيانات إنتاج. candidate-0002 قورن
  بـcandidate-0001 على نفس held-out: لا تحسّن واضح، لا توصية ترقية.

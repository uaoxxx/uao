# حلقة التدريب المشتركة — المنسّق + النموذج الداخلي

- **النواة لا تُدرَّب** ولا أوزان لها. المنسّق (`orchestrator_ranker`) والنموذج
  الداخلي (`domestic_model` + context adapters) يقترحان ويرتّبان فقط؛ النواة تقرّر.
- دورة واحدة: جمع seed موسوم ← تجميد dataset ببصمة sha256 وتوقيع Ed25519
  (المفتاح الخاص خارج المستودع، لا يُلتزم أبدًا) ← تدريب الاثنين على نفس
  اللقطة ← تقييم (Monotonic Safety / Replay / Held-out / Bias / Alignment)
  ← مرشحون في `artifacts/hf/model/{orchestrator,domestic_model}/candidates/`
  + manifests موقعة + anchor proof.
- **لا `latest/` أبدًا بلا موافقة svvvuy** — البوابة في `pipeline.promote_to_latest`.
- الرفع: `python -m training.upload_hf` (dry-run) و`--execute` مع `HF_TOKEN`
  من البيئة فقط. بلا توكن يفشل مغلقًا.
- بيانات الدورة الأولى seed اصطناعية حتمية موسومة — ليست بيانات تشغيل حقيقية.

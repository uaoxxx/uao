# CHANGELOG
## غير مُصدر — معالجة تدقيق عدائي خارجي (2026-12-25)
- إصلاح 9 حرجة و22 عالية تقريبًا باختبارات عدائية (182 اختبارًا، تغطية 81% مقاسة).
- كسور توافق أمنية مقصودة موثقة في docs/AUDIT_REMEDIATION.md.
- أرقام دورات 4–6 ملوثة (T-05) وتحتاج إعادة قياس.
## 0.1.0 — ما قبل الإصدار (غير موسوم v1.0.0)
- توليف موحّد من v2+v3 مع توثيق التناقضات.
- نواة Python: مقولات خمس، ToolGateway ست خطوات، PolicyEngine، ApprovalStore
  (بصمة/استخدام واحد/SoD بشري)، DelegationAuthority مضيّق رياضيًا،
  unknown_outcome+Reconciler، AuditChain+ExternalAnchor، Ed25519/SSHSIG حقيقي،
  inbox بلا قفز، kernel.lock/KERNEL_ABI، IPC موقّع.
- غلاف: 6 محوّلات، 6 سياقات، 6 حزم مجالات، ShellLearning، ShellMutation.
- تعلّم/تطوّر: KernelLearning، ShadowReplay، MonotonicSafety، EvolutionEngine.
- واجهات: CLI، API محلية مصادقة، Web UI عربي/إنجليزي، Worker.
- 39 اختبارًا تمرّ آنذاك، تغطية 90% آنذاك (أرقام تاريخية؛ الحالي أعلاه).
- بنية تحتية: تعريفات فقط غير مختبرة. لا ترخيص (قرار مالك). لا وسم v1.0.0.

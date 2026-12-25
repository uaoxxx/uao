"""Joint orchestrator + domestic-model training loop.

Architectural separation (binding): the kernel is never trained and has no
weights. The orchestrator and the domestic model only *propose / rank*;
the kernel decides. Candidates are never promoted to ``latest`` without
svvvuy approval.
"""

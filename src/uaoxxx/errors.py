"""Fail-closed error taxonomy. Every refusal is explicit and auditable.

Gateway refusals are returned as denied results *and* written to the
audit chain (K-12); these exceptions are for the component APIs
(approvals, delegation, store, learning) that refuse by raising.
"""
class UaoxxxError(Exception):
    code = "uaoxxx_error"
class ValidationError(UaoxxxError):
    code = "validation_error"
class AuthenticationError(UaoxxxError):
    code = "authentication_error"
class ReplayError(UaoxxxError):
    code = "replay_rejected"
class PolicyDenied(UaoxxxError):
    code = "policy_denied"
class ApprovalError(UaoxxxError):
    code = "approval_error"
class DelegationError(UaoxxxError):
    code = "delegation_expansion"
class UnknownOutcomeError(UaoxxxError):
    code = "unknown_outcome"
class AuditError(UaoxxxError):
    code = "audit_integrity"
class CryptoError(UaoxxxError):
    code = "crypto_error"
class InboxError(UaoxxxError):
    code = "inbox_stage"
class LearningError(UaoxxxError):
    code = "learning_error"
class MutationError(UaoxxxError):
    code = "mutation_error"
class CapacityError(UaoxxxError):
    code = "capacity_exceeded_fail_closed"
class StateLockedError(UaoxxxError):
    code = "state_writer_locked"

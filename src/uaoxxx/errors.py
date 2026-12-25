"""Fail-closed error taxonomy. Every refusal is explicit and auditable."""
class UaoxxxError(Exception):
    code = "uaoxxx_error"
class ValidationError(UaoxxxError):
    code = "validation_error"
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

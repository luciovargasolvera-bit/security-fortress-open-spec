"""Security Fortress Open SDK (local, zero dependencies).

Implements the Fortress Open Spec v0.1.0 client-side primitives:
context surgery (sanitize), semantic rollback, and immunological
signatures. Nothing here makes network calls.
"""

from .core import (
    SPEC_VERSION,
    FortressError,
    ConfirmationRequired,
    sanitize_context,
    create_snapshot,
    plan_rollback,
    apply_rollback,
    create_signature,
    match_signatures,
    export_signature_pack,
    append_audit_event,
    verify_audit_chain,
)

__all__ = [
    "SPEC_VERSION",
    "FortressError",
    "ConfirmationRequired",
    "sanitize_context",
    "create_snapshot",
    "plan_rollback",
    "apply_rollback",
    "create_signature",
    "match_signatures",
    "export_signature_pack",
    "append_audit_event",
    "verify_audit_chain",
]

__version__ = "0.1.0"

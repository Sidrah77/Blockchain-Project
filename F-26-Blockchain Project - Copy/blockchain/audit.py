
"""Creation and validation of medical record access audit events."""

from time import time
from uuid import uuid4

from security import sha256_hash, verify_signature


# Fields included in the digital signature
SIGNED_FIELDS = (
    "event_id",
    "user_id",
    "user_role",
    "patient_id",
    "record_id",
    "action",
    "access_status",
    "timestamp",
)


def signed_payload(event):
    """Return the fields that must be digitally signed."""
    return {
        field: event[field]
        for field in SIGNED_FIELDS
    }


def create_audit_event(
    user_id,
    user_role,
    patient_id,
    record_id,
    action,
    access_status,
    public_key,
    signature,
    timestamp=None,
    event_id=None
):
    """Create a medical record access audit event."""

    event = {
        "event_id": event_id or f"AUDIT-{uuid4().hex[:12].upper()}",
        "user_id": str(user_id),
        "user_role": str(user_role),
        "patient_id": str(patient_id),
        "record_id": str(record_id),
        "action": str(action).upper(),
        "access_status": str(access_status).upper(),
        "timestamp": float(timestamp if timestamp is not None else time()),
    }

    # Validate the requested action
    if event["action"] not in {"VIEW", "UPDATE", "DOWNLOAD"}:
        raise ValueError("Unsupported action.")

    # Validate access status
    if event["access_status"] not in {"AUTHORIZED", "DENIED"}:
        raise ValueError(
            "Access status must be AUTHORIZED or DENIED."
        )

    event["public_key"] = public_key
    event["signature"] = signature

    # Generate SHA-256 hash of the complete event
    event["event_hash"] = sha256_hash(event)

    return event


def validate_audit_event(event):
    """Verify the audit event hash and digital signature."""

    try:
        required_fields = (
            set(SIGNED_FIELDS)
            | {"public_key", "signature", "event_hash"}
        )

        if not required_fields.issubset(event):
            return False

        # Recalculate the event hash
        hash_data = {
            key: value
            for key, value in event.items()
            if key != "event_hash"
        }

        calculated_hash = sha256_hash(hash_data)

        if calculated_hash != event["event_hash"]:
            return False

        # Verify the RSA digital signature
        return verify_signature(
            signed_payload(event),
            event["signature"],
            event["public_key"]
        )

    except (KeyError, TypeError, ValueError):
        return False



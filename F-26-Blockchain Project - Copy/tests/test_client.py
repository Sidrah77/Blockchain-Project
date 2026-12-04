
"""Automated tests for MediChain access management and client security."""

import sys
import pytest

from pathlib import Path
from unittest.mock import patch


# Locate the client application
ROOT = Path(__file__).resolve().parent.parent

sys.path.insert(0, str(ROOT))

from blockchain_client import blockchain_client as medical_client


# Create a Flask test client
@pytest.fixture
def client():

    medical_client.app.config["TESTING"] = True

    # Reset patient permissions before each test
    medical_client.PERMISSIONS["PAT-001"].clear()
    medical_client.PERMISSIONS["PAT-002"].clear()

    medical_client.FAILED_EVENTS.clear()

    # Simulate a working blockchain connection
    with patch.object(
        medical_client,
        "blockchain_health",
        return_value=True
    ), patch.object(
        medical_client,
        "submit_audit_event",
        return_value={
            "success": True,
            "verification": "Verified - Pending mining"
        }
    ), patch.object(
        medical_client,
        "get_audit_events",
        return_value={
            "confirmed_events": [],
            "pending_events": [],
            "total": 0
        }
    ), patch.object(
        medical_client,
        "check_blockchain_integrity",
        return_value=True
    ):

        with medical_client.app.test_client() as test_client:

            yield test_client

    # Clean up after each test
    medical_client.PERMISSIONS["PAT-001"].clear()
    medical_client.PERMISSIONS["PAT-002"].clear()
    medical_client.FAILED_EVENTS.clear()


# Authenticate a user for route testing
def authenticate(client, username):

    with client.session_transaction() as session:

        session["username"] = username

        session["csrf_token"] = "test-csrf-token"


# Submit a medical record access request
def request_record(client, record_id):

    return client.post(
        "/generate/transaction",
        data={
            "record_id": record_id,
            "action": "VIEW",
            "csrf_token": "test-csrf-token"
        }
    )


# Test 1: Login page loads successfully
def test_login_page(client):

    response = client.get("/")

    assert response.status_code == 200

    assert b"MediChain" in response.data


# Test 2: Valid login credentials
def test_valid_login(client):

    client.get("/")

    with client.session_transaction() as session:

        token = session["csrf_token"]

    response = client.post(
        "/login",
        data={
            "username": "patient1",
            "password": "Patient123",
            "csrf_token": token
        }
    )

    assert response.status_code == 302

    with client.session_transaction() as session:

        assert session["username"] == "patient1"


# Test 3: Invalid login credentials
def test_invalid_login(client):

    client.get("/")

    with client.session_transaction() as session:

        token = session["csrf_token"]

    response = client.post(
        "/login",
        data={
            "username": "patient1",
            "password": "WrongPassword",
            "csrf_token": token
        }
    )

    assert response.status_code == 401

    with client.session_transaction() as session:

        assert "username" not in session


# Test 4: Logout clears the authenticated session
def test_logout(client):

    authenticate(client, "patient1")

    response = client.post(
        "/logout",
        data={
            "csrf_token": "test-csrf-token"
        }
    )

    assert response.status_code == 302

    with client.session_transaction() as session:

        assert "username" not in session


# Test 5: Anonymous access to medical records is blocked
def test_unauthenticated_record_access(client):

    response = client.get("/make/transaction")

    assert response.status_code == 302


# Test 6: Anonymous access to audit history is blocked
def test_unauthenticated_audit_access(client):

    response = client.get("/view/transactions")

    assert response.status_code == 302


# Test 7: Patient can access their own medical record
def test_patient_own_record(client):

    authenticate(client, "patient1")

    response = request_record(client, "REC-001")

    assert response.status_code == 200

    assert b"Access Authorized" in response.data

    assert b"No abnormal findings" in response.data


# Test 8: Patient cannot access another patient's record
def test_patient_other_record(client):

    authenticate(client, "patient1")

    response = request_record(client, "REC-002")

    assert response.status_code == 403

    assert b"Access Denied" in response.data

    assert b"Fictional demonstration record" not in response.data


# Test 9: Second patient can access their own record
def test_second_patient_record(client):

    authenticate(client, "patient2")

    response = request_record(client, "REC-002")

    assert response.status_code == 200

    assert b"Access Authorized" in response.data


# Test 10: Doctor cannot access a record without consent
def test_doctor_without_permission(client):

    authenticate(client, "doctor1")

    response = request_record(client, "REC-001")

    assert response.status_code == 403

    assert b"Access Denied" in response.data

    assert b"No abnormal findings" not in response.data


# Test 11: Patient can grant doctor permission
def test_grant_doctor_permission(client):

    authenticate(client, "patient1")

    response = client.post(
        "/permissions",
        data={
            "doctor": "doctor1",
            "action": "grant",
            "csrf_token": "test-csrf-token"
        }
    )

    assert response.status_code == 302

    assert "DOC-001" in medical_client.PERMISSIONS["PAT-001"]


# Test 12: Doctor can access an authorized record
def test_doctor_with_permission(client):

    medical_client.PERMISSIONS["PAT-001"].add("DOC-001")

    authenticate(client, "doctor1")

    response = request_record(client, "REC-001")

    assert response.status_code == 200

    assert b"Access Authorized" in response.data

    assert b"No abnormal findings" in response.data


# Test 13: Consent does not apply to another patient's record
def test_doctor_permission_scope(client):

    medical_client.PERMISSIONS["PAT-001"].add("DOC-001")

    authenticate(client, "doctor1")

    response = request_record(client, "REC-002")

    assert response.status_code == 403

    assert b"Access Denied" in response.data


# Test 14: Revoking consent removes doctor access
def test_revoke_doctor_permission(client):

    medical_client.PERMISSIONS["PAT-001"].add("DOC-001")

    authenticate(client, "patient1")

    response = client.post(
        "/permissions",
        data={
            "doctor": "doctor1",
            "action": "revoke",
            "csrf_token": "test-csrf-token"
        }
    )

    assert response.status_code == 302

    assert "DOC-001" not in medical_client.PERMISSIONS["PAT-001"]

    authenticate(client, "doctor1")

    response = request_record(client, "REC-001")

    assert response.status_code == 403


# Test 15: Doctor cannot grant their own permission
def test_privilege_escalation(client):

    authenticate(client, "doctor1")

    response = client.post(
        "/permissions",
        data={
            "doctor": "doctor1",
            "action": "grant",
            "csrf_token": "test-csrf-token"
        }
    )

    assert response.status_code == 403

    assert "DOC-001" not in medical_client.PERMISSIONS["PAT-001"]


# Test 16: Administrator cannot access confidential records
def test_administrator_record_access(client):

    authenticate(client, "admin1")

    response = request_record(client, "REC-001")

    assert response.status_code == 403

    assert b"No abnormal findings" not in response.data


# Test 17: Administrator can access audit history
def test_administrator_audit_history(client):

    authenticate(client, "admin1")

    response = client.get("/view/transactions")

    assert response.status_code == 200

    assert b"Medical Access Audit History" in response.data


# Test 18: Missing CSRF token is rejected
def test_missing_csrf_token(client):

    authenticate(client, "patient1")

    response = client.post(
        "/generate/transaction",
        data={
            "record_id": "REC-001",
            "action": "VIEW"
        }
    )

    assert response.status_code == 400


# Test 19: Incorrect CSRF token is rejected
def test_invalid_csrf_token(client):

    authenticate(client, "patient1")

    response = client.post(
        "/generate/transaction",
        data={
            "record_id": "REC-001",
            "action": "VIEW",
            "csrf_token": "incorrect-token"
        }
    )

    assert response.status_code == 400


# Test 20: Non-administrators cannot mine blocks
def test_unauthorized_mining(client):

    authenticate(client, "doctor1")

    response = client.post(
        "/mine",
        data={
            "csrf_token": "test-csrf-token"
        }
    )

    assert response.status_code == 403


# Test 21: Administrator can request mining
def test_administrator_mining(client):

    authenticate(client, "admin1")

    with patch.object(
        medical_client.requests,
        "post"
    ) as mock_post:

        mock_post.return_value.status_code = 201

        response = client.post(
            "/mine",
            data={
                "csrf_token": "test-csrf-token"
            }
        )

        assert response.status_code == 302

        mock_post.assert_called_once_with(
            medical_client.BLOCKCHAIN_URL + "/mine",
            timeout=10
        )


# Test 22: Unknown medical records are denied
def test_unknown_medical_record(client):

    authenticate(client, "patient1")

    response = request_record(client, "REC-999")

    assert response.status_code == 403


# Test 23: Access is blocked when blockchain auditing fails
def test_blockchain_unavailable(client):

    authenticate(client, "patient1")

    with patch.object(
        medical_client,
        "submit_audit_event",
        return_value={
            "success": False,
            "verification": "Blockchain unavailable"
        }
    ):

        response = request_record(client, "REC-001")

    assert response.status_code == 503

    assert b"No abnormal findings" not in response.data

    assert len(medical_client.FAILED_EVENTS) == 1


# Test 24: Denied access attempts are submitted for auditing
def test_denied_access_auditing(client):

    authenticate(client, "doctor1")

    with patch.object(
        medical_client,
        "submit_audit_event",
        return_value={
            "success": True,
            "verification": "Verified - Pending mining"
        }
    ) as mock_submit:

        response = request_record(client, "REC-001")

    assert response.status_code == 403

    mock_submit.assert_called_once()

    event = mock_submit.call_args.args[0]

    assert event["user_id"] == "DOC-001"

    assert event["access_status"] == "DENIED"

    assert event["record_id"] == "REC-001"

    assert "signature" in event


# Test 25: Authorized access attempts are submitted for auditing
def test_authorized_access_auditing(client):

    authenticate(client, "patient1")

    with patch.object(
        medical_client,
        "submit_audit_event",
        return_value={
            "success": True,
            "verification": "Verified - Pending mining"
        }
    ) as mock_submit:

        response = request_record(client, "REC-001")

    assert response.status_code == 200

    mock_submit.assert_called_once()

    event = mock_submit.call_args.args[0]

    assert event["user_id"] == "PAT-001"

    assert event["access_status"] == "AUTHORIZED"

    assert event["action"] == "VIEW"


# Test 26: Doctor cannot see another user's audit events
def test_audit_history_privacy(client):

    doctor = medical_client.USERS["doctor1"]

    event = {
        "user_id": "PAT-002",
        "patient_id": "PAT-002",
        "record_id": "REC-002"
    }

    assert medical_client.can_view_audit_event(
        doctor, event
    ) is False


# Test 27: Patient can see attempts to access their records
def test_patient_audit_visibility(client):

    patient = medical_client.USERS["patient1"]

    event = {
        "user_id": "DOC-001",
        "patient_id": "PAT-001",
        "record_id": "REC-001"
    }

    assert medical_client.can_view_audit_event(
        patient, event
    ) is True


# Test 28: Administrator can view all audit events
def test_admin_audit_visibility(client):

    admin = medical_client.USERS["admin1"]

    event = {
        "user_id": "DOC-001",
        "patient_id": "PAT-002",
        "record_id": "REC-002"
    }

    assert medical_client.can_view_audit_event(
        admin, event
    ) is True


# Test 29: Digital signature is valid
def test_signed_audit_event(client):

    from security import verify_signature
    from audit import signed_payload

    event = medical_client.create_signed_event(
        "doctor1",
        "REC-001",
        "VIEW",
        False
    )

    assert verify_signature(
        signed_payload(event),
        event["signature"],
        event["public_key"]
    ) is True


# Test 30: Modifying signed audit data invalidates the signature
def test_tampered_audit_signature(client):

    from security import verify_signature
    from audit import signed_payload

    event = medical_client.create_signed_event(
        "doctor1",
        "REC-001",
        "VIEW",
        False
    )

    # Attempt to change the original authorization decision
    event["access_status"] = "AUTHORIZED"

    assert verify_signature(
        signed_payload(event),
        event["signature"],
        event["public_key"]
    ) is False

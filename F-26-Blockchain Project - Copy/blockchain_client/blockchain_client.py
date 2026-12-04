
"""MediChain client for medical record access management."""

from flask import Flask, render_template, request
from flask import session, redirect, url_for, abort, flash
from werkzeug.security import generate_password_hash
from werkzeug.security import check_password_hash
from functools import wraps
from datetime import datetime, timezone
from zoneinfo import ZoneInfo
from pathlib import Path
from time import time
from uuid import uuid4

import os
import sys
import secrets
import requests


# Import the security functions created by Member 1
ROOT = Path(__file__).resolve().parent.parent

BLOCKCHAIN_DIR = ROOT / "blockchain"

sys.path.insert(0, str(BLOCKCHAIN_DIR))

from security import generate_rsa_key_pair, sign_payload
from audit import signed_payload, validate_audit_event


# Initialize the Flask application
app = Flask(__name__)

app.secret_key = os.getenv(
    "FLASK_SECRET_KEY"
) or secrets.token_hex(32)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax"
)


# Address of the blockchain node
BLOCKCHAIN_URL = os.getenv(
    "BLOCKCHAIN_URL",
    "http://127.0.0.1:5001"
).rstrip("/")


# Create a user with a password and RSA key pair
def create_user(user_id, role, password):

    private_key, public_key = generate_rsa_key_pair()

    return {
        "user_id": user_id,
        "role": role,
        "password": generate_password_hash(password),
        "private_key": private_key,
        "public_key": public_key
    }


# Fictional user accounts
USERS = {
    "patient1": create_user(
        "PAT-001", "PATIENT", "Patient123"
    ),

    "patient2": create_user(
        "PAT-002", "PATIENT", "Patient456"
    ),

    "doctor1": create_user(
        "DOC-001", "DOCTOR", "Doctor123"
    ),

    "admin1": create_user(
        "ADM-001", "ADMINISTRATOR", "Admin123"
    )
}


# Fictional medical records
# Medical information is stored outside the blockchain
MEDICAL_RECORDS = {
    "REC-001": {
        "patient_id": "PAT-001",
        "description": "Routine medical examination",
        "diagnosis": "No abnormal findings"
    },

    "REC-002": {
        "patient_id": "PAT-002",
        "description": "Routine follow-up examination",
        "diagnosis": "Fictional demonstration record"
    }
}


# Doctors authorized by each patient
PERMISSIONS = {
    "PAT-001": set(),
    "PAT-002": set()
}


# Store access attempts if the blockchain is unavailable
FAILED_EVENTS = []


# Generate and verify CSRF tokens
@app.before_request
def csrf_protection():

    if "csrf_token" not in session:

        session["csrf_token"] = secrets.token_hex(32)

    if request.method == "POST":

        token = request.form.get("csrf_token", "")

        if not secrets.compare_digest(
            token, session["csrf_token"]
        ):
            abort(400)


# Prevent confidential pages from being cached
@app.after_request
def prevent_caching(response):

    response.headers["Cache-Control"] = "no-store"

    return response


# Get the currently authenticated user
def current_user():

    username = session.get("username")

    return USERS.get(username)


# Require authentication before accessing protected pages
def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if current_user() is None:

            return redirect(url_for("index"))

        return function(*args, **kwargs)

    return wrapper


# Verify medical record access permissions
def check_permission(username, record_id, action="VIEW"):

    user = USERS.get(username)

    record = MEDICAL_RECORDS.get(record_id)

    if user is None or record is None:

        return False

    # This client only implements viewing medical records
    if action != "VIEW":

        return False

    # Patients can view their own records
    if user["role"] == "PATIENT":

        return user["user_id"] == record["patient_id"]

    # Doctors require authorization from the patient
    if user["role"] == "DOCTOR":

        patient_id = record["patient_id"]

        return user["user_id"] in PERMISSIONS.get(
            patient_id, set()
        )

    # Administrators manage audit history, not medical records
    return False


# Create a digitally signed medical access event
def create_signed_event(username, record_id, action, authorized):

    user = USERS[username]

    record = MEDICAL_RECORDS.get(record_id, {})

    # These eight fields match Member 1's SIGNED_FIELDS
    event = {
        "event_id": f"AUDIT-{uuid4().hex[:12].upper()}",
        "user_id": user["user_id"],
        "user_role": user["role"],
        "patient_id": record.get("patient_id", "UNKNOWN"),
        "record_id": record_id,
        "action": action.upper(),
        "access_status": (
            "AUTHORIZED" if authorized else "DENIED"
        ),
        "timestamp": float(time())
    }

    # Sign the event using RSA-PSS and SHA-256
    signature = sign_payload(
        signed_payload(event),
        user["private_key"]
    )

    # Add the public key and digital signature
    event["public_key"] = user["public_key"]

    event["signature"] = signature

    return event


# Send the signed event to the blockchain node
def submit_audit_event(event):

    try:

        response = requests.post(
            BLOCKCHAIN_URL + "/audit-events",
            json=event,
            timeout=5
        )

        if response.status_code == 201:

            data = response.json()

            accepted_event = data.get("event", {})

            # Confirm the returned event matches the submitted event
            if (
                validate_audit_event(accepted_event)
                and all(
                    accepted_event.get(key) == value
                    for key, value in event.items()
                )
            ):

                return {
                    "success": True,
                    "verification": "Verified - Pending mining",
                    "event": accepted_event
                }

            return {
                "success": False,
                "verification": "Invalid blockchain response"
            }

        return {
            "success": False,
            "verification": (
                f"Rejected by blockchain ({response.status_code})"
            )
        }

    except requests.RequestException:

        return {
            "success": False,
            "verification": "Blockchain unavailable"
        }

    except (ValueError, TypeError, KeyError, AttributeError):

        return {
            "success": False,
            "verification": "Invalid blockchain response"
        }


# Retrieve pending and confirmed events from the blockchain
def get_audit_events():

    try:

        response = requests.get(
            BLOCKCHAIN_URL + "/audit-events",
            timeout=5
        )

        response.raise_for_status()

        return response.json()

    except (requests.RequestException, ValueError):

        return None


# Check the integrity of the blockchain
def check_blockchain_integrity():

    try:

        response = requests.get(
            BLOCKCHAIN_URL + "/chain/validate",
            timeout=5
        )

        response.raise_for_status()

        return response.json().get("valid") is True

    except (requests.RequestException, ValueError, AttributeError):

        return None


# Check whether the blockchain node is available
def blockchain_health():

    try:

        response = requests.get(
            BLOCKCHAIN_URL + "/health",
            timeout=3
        )

        return (
            response.status_code == 200
            and response.json().get("status") == "running"
        )

    except (requests.RequestException, ValueError, AttributeError):

        return False


# Convert blockchain timestamps into readable dates
def format_timestamp(timestamp):

    try:
        local_time = datetime.fromtimestamp(
            float(timestamp),
            tz=ZoneInfo("America/Toronto")
        )

        return local_time.strftime(
            "%b %d, %Y - %I:%M:%S %p %Z"
        )

    except (ValueError, TypeError, OverflowError, OSError):
        return "Unknown timestamp"


# Determine who can see a specific audit event
def can_view_audit_event(user, event):

    # Administrators can see the complete audit history
    if user["role"] == "ADMINISTRATOR":

        return True

    # Users can see their own access attempts
    if event.get("user_id") == user["user_id"]:

        return True

    # Patients can see attempts to access their own records
    if user["role"] == "PATIENT":

        return event.get("patient_id") == user["user_id"]

    return False


# Medical dashboard
@app.route("/")
def index():

    user = current_user()

    if user is None:

        return render_template(
            "index.html",
            username=None
        )

    return render_template(
        "index.html",
        username=session["username"],
        user_id=user["user_id"],
        role=user["role"],
        permissions=PERMISSIONS.get(
            user["user_id"], set()
        ),
        blockchain_online=blockchain_health()
    )


# Authenticate users
@app.route("/login", methods=["POST"])
def login():

    username = request.form.get("username", "").strip()

    password = request.form.get("password", "")

    user = USERS.get(username)

    if user and check_password_hash(
        user["password"], password
    ):

        session.clear()

        session["username"] = username

        session["csrf_token"] = secrets.token_hex(32)

        return redirect(url_for("index"))

    return render_template(
        "index.html",
        username=None,
        error="Invalid username or password"
    ), 401


# End the authenticated session
@app.route("/logout", methods=["POST"])
def logout():

    session.clear()

    return redirect(url_for("index"))


# Allow patients to manage doctor permissions
@app.route("/permissions", methods=["POST"])
@login_required
def manage_permissions():

    user = current_user()

    # Only patients can grant or revoke access
    if user["role"] != "PATIENT":

        abort(403)

    doctor_username = request.form.get("doctor", "")

    action = request.form.get("action", "")

    doctor = USERS.get(doctor_username)

    if doctor is None or doctor["role"] != "DOCTOR":

        abort(400)

    patient_id = user["user_id"]

    doctor_id = doctor["user_id"]

    if action == "grant":

        PERMISSIONS[patient_id].add(doctor_id)

        flash("Doctor access has been authorized.")

    elif action == "revoke":

        PERMISSIONS[patient_id].discard(doctor_id)

        flash("Doctor access has been revoked.")

    else:

        abort(400)

    return redirect(url_for("index"))


# Display the medical record access form
@app.route("/make/transaction")
@login_required
def make_transactions():

    user = current_user()

    return render_template(
        "make_transaction.html",
        username=session["username"],
        user_id=user["user_id"],
        role=user["role"]
    )


# Process a medical record access request
@app.route("/generate/transaction", methods=["POST"])
@login_required
def generate_transaction():

    username = session["username"]

    user = current_user()

    record_id = request.form.get(
        "record_id", ""
    ).strip().upper()

    action = request.form.get(
        "action", "VIEW"
    ).strip().upper()

    if not record_id or len(record_id) > 40:

        abort(400)

    # This version only implements viewing records
    if action != "VIEW":

        abort(400)

    # Check the user's authorization
    authorized = check_permission(
        username,
        record_id,
        action
    )

    # Create a signed audit event
    event = create_signed_event(
        username,
        record_id,
        action,
        authorized
    )

    # Log both authorized and denied attempts
    submission = submit_audit_event(event)

    # Prepare the result for the interface
    result = event.copy()

    result["verification"] = submission["verification"]

    result["formatted_timestamp"] = format_timestamp(
        event["timestamp"]
    )

    # Do not reveal the medical record if auditing fails
    if not submission["success"]:

        FAILED_EVENTS.append(result.copy())

        return render_template(
            "make_transaction.html",
            username=username,
            user_id=user["user_id"],
            role=user["role"],
            result=result,
            record=None,
            error="Access blocked because the audit could not be recorded."
        ), 503

    # Display the medical record only when authorized
    record = MEDICAL_RECORDS[record_id] if authorized else None

    return render_template(
        "make_transaction.html",
        username=username,
        user_id=user["user_id"],
        role=user["role"],
        result=result,
        record=record
    ), 200 if authorized else 403


# Display the blockchain audit history
@app.route("/view/transactions")
@login_required
def view_transactions():

    user = current_user()

    data = get_audit_events()

    chain_valid = check_blockchain_integrity()

    logs = []

    if data is not None:

        event_groups = [
            ("Confirmed", data.get("confirmed_events", [])),
            ("Pending", data.get("pending_events", []))
        ]

        for state, events in event_groups:

            for event in events:

                if not can_view_audit_event(user, event):

                    continue

                entry = event.copy()

                entry["blockchain_state"] = state

                entry["formatted_timestamp"] = format_timestamp(
                    event.get("timestamp")
                )

                # Independently verify the event hash and signature
                if not validate_audit_event(event):

                    entry["verification"] = "Invalid event"

                elif state == "Pending":

                    entry["verification"] = "Verified - Pending mining"

                elif chain_valid is True:

                    entry["verification"] = "Verified - Confirmed"

                elif chain_valid is False:

                    entry["verification"] = "Blockchain integrity failed"

                else:

                    entry["verification"] = "Chain verification unavailable"

                logs.append(entry)

    # Include unsuccessful audit submissions
    for event in FAILED_EVENTS:

        if can_view_audit_event(user, event):

            entry = event.copy()

            entry["blockchain_state"] = "Not recorded"

            logs.append(entry)

    # Display the newest events first
    logs.sort(
        key=lambda event: event.get("timestamp", 0),
        reverse=True
    )

    return render_template(
        "view_transactions.html",
        username=session["username"],
        user_id=user["user_id"],
        role=user["role"],
        logs=logs,
        chain_valid=chain_valid,
        blockchain_online=data is not None
    )


# Allow administrators to mine pending audit events
@app.route("/mine", methods=["POST"])
@login_required
def mine_events():

    user = current_user()

    if user["role"] != "ADMINISTRATOR":

        abort(403)

    try:

        response = requests.post(
            BLOCKCHAIN_URL + "/mine",
            timeout=10
        )

        if response.status_code == 201:

            flash("Pending audit events have been mined.")

        else:

            flash(
                response.json().get(
                    "error",
                    "Unable to mine audit events."
                )
            )

    except (requests.RequestException, ValueError, AttributeError):

        flash("Unable to communicate with the blockchain.")

    return redirect(url_for("view_transactions"))


# Start the MediChain client
if __name__ == "__main__":

    from argparse import ArgumentParser

    parser = ArgumentParser()

    parser.add_argument(
        "-p",
        "--port",
        default=8000,
        type=int,
        help="Port to listen to"
    )

    args = parser.parse_args()

    app.run(
        host="127.0.0.1",
        port=args.port,
        debug=False
    )

"""Automated tests for MediChain blockchain and security"""

import os
import sys
import unittest

# add blockchain directory to Python path
ROOT = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

BLOCKCHAIN_DIR = os.path.join(
    ROOT,
    "blockchain"
)

sys.path.insert(0, BLOCKCHAIN_DIR)

from audit import create_audit_event
from security import (
    generate_rsa_key_pair,
    sign_payload,
    sha256_hash
)

from blockchain import Blockchain


class BlockchainSecurityTests(unittest.TestCase):

    def setUp(self):

        # Generate RSA keys for testing
        self.private_key, self.public_key = (
            generate_rsa_key_pair()
        )

        self.chain = Blockchain()

    def make_event(self):

        # Create audit information
        data = {
            "event_id": "AUDIT-TEST-001",
            "user_id": "DOC-001",
            "user_role": "DOCTOR",
            "patient_id": "PAT-001",
            "record_id": "REC-001",
            "action": "VIEW",
            "access_status": "AUTHORIZED",
            "timestamp": 1796230800.0
        }

        # Digitally  sign the audit information
        signature = sign_payload(
            data,
            self.private_key
        )

        # Create the signed audit event
        event = create_audit_event(
            user_id=data["user_id"],
            user_role=data["user_role"],
            patient_id=data["patient_id"],
            record_id=data["record_id"],
            action=data["action"],
            access_status=data["access_status"],
            public_key=self.public_key,
            signature=signature,
            timestamp=data["timestamp"],
            event_id=data["event_id"]
        )

        return event

    def test_sha256_is_deterministic(self):

        first_hash = sha256_hash("MediChain")

        second_hash = sha256_hash("MediChain")

        self.assertEqual(
            first_hash,
            second_hash
        )

        self.assertNotEqual(
            first_hash,
            sha256_hash("Changed")
        )

    def test_valid_event_is_accepted(self):

        event = self.make_event()

        result = self.chain.add_audit_event(event)

        self.assertEqual(result, 2)

    def test_mine_creates_block(self):

        event = self.make_event()

        self.chain.add_audit_event(event)

        block = self.chain.mine_pending_events()

        self.assertEqual(
            block["block_number"],
            2
        )

        self.assertEqual(
            len(block["events"]),
            1
        )

        self.assertTrue(
            self.chain.valid_chain(self.chain.chain)
        )


    def test_tampered_event_is_detected(self):

        event = self.make_event()

        self.chain.add_audit_event(event)

        self.chain.mine_pending_events()

        # Modify an existing audit event
        self.chain.chain[1]["events"][0][
            "record_id"
        ] = "REC-CHANGED"

        self.assertFalse(
            self.chain.valid_chain(self.chain.chain)
        )


    def test_tampered_previous_hash_is_detected(self):

        event = self.make_event()

        self.chain.add_audit_event(event)

        self.chain.mine_pending_events()

        # Change the previous block hash
        self.chain.chain[1][
            "previous_hash"
        ] = "incorrect"

        self.assertFalse(
            self.chain.valid_chain(self.chain.chain)
        )


if __name__ == "__main__":

    unittest.main()

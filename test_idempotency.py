"""Tests for encrypted shared-state request replay records."""
from __future__ import annotations

import os
import unittest
from unittest.mock import patch

import gateway
import postgres_store


class IdempotencyEncryptionTests(unittest.TestCase):
    def test_response_is_encrypted_and_replay_requires_exact_scope(self):
        secret = "synthetic-shared-capability-key-for-idempotency-tests"
        arguments = {
            "principal_id": gateway.IDEMPOTENCY_PRINCIPAL,
            "idempotency_key": "test-key-0123456789abcdef",
            "operation": "POST /internal/authorize",
            "request_digest": "a" * 64,
            "response_status": 200,
        }
        plaintext = b'{"capability_token":"synthetic-capability"}'
        with patch.dict(os.environ, {"ACP_CAPABILITY_SIGNING_KEY": secret}):
            ciphertext = gateway.encrypt_idempotency_response(plaintext, **arguments)
            self.assertNotIn(plaintext, ciphertext)
            self.assertEqual(gateway.decrypt_idempotency_response(ciphertext, **arguments), plaintext)
            for changed in (
                {**arguments, "operation": "POST /internal/report"},
                {**arguments, "request_digest": "b" * 64},
                {**arguments, "response_status": 403},
            ):
                with self.subTest(changed=changed):
                    with self.assertRaises(postgres_store.StorageError):
                        gateway.decrypt_idempotency_response(ciphertext, **changed)

    def test_tampering_and_signing_key_rotation_fail_closed(self):
        arguments = {
            "principal_id": gateway.IDEMPOTENCY_PRINCIPAL,
            "idempotency_key": "test-key-0123456789abcdef",
            "operation": "POST /internal/report",
            "request_digest": "c" * 64,
            "response_status": 200,
        }
        with patch.dict(os.environ, {"ACP_CAPABILITY_SIGNING_KEY": "first-key"}):
            ciphertext = gateway.encrypt_idempotency_response(b'{"ok":true}', **arguments)
        with patch.dict(os.environ, {"ACP_CAPABILITY_SIGNING_KEY": "rotated-key"}):
            with self.assertRaises(postgres_store.StorageError):
                gateway.decrypt_idempotency_response(ciphertext, **arguments)
        with patch.dict(os.environ, {"ACP_CAPABILITY_SIGNING_KEY": "first-key"}):
            damaged = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
            with self.assertRaises(postgres_store.StorageError):
                gateway.decrypt_idempotency_response(damaged, **arguments)

    def test_one_use_capability_verification_is_not_replayable(self):
        self.assertNotIn("/internal/verify-capability", gateway.IDEMPOTENT_POSTS)
        self.assertIn("/internal/authorize", gateway.IDEMPOTENT_POSTS)
        self.assertIn("/internal/report", gateway.IDEMPOTENT_POSTS)
        self.assertEqual(gateway.IDEMPOTENCY_MAX_KEY_CHARS, 128)


if __name__ == "__main__":
    unittest.main()

import unittest

from webhook_signature import (
    sign_payload,
    sign_request,
    sign_v1_request,
    verify_request,
    verify_signature,
    verify_v1_request,
)


class WebhookSignatureTests(unittest.TestCase):
    def setUp(self):
        self.secret = b"local-test-secret"
        self.body = b'{"event":"build.completed","id":"evt-1"}'
        self.timestamp = 1700000000

    def test_valid_raw_signature_primitive(self):
        signature = sign_payload(self.secret, self.body)
        self.assertTrue(verify_signature(self.secret, self.body, signature))

    def test_valid_timestamped_request(self):
        signature = sign_request(self.secret, self.body, self.timestamp)
        self.assertTrue(
            verify_request(
                self.secret,
                self.body,
                signature,
                str(self.timestamp),
                now=self.timestamp,
            )
        )

    def test_valid_v1_request_authenticates_key_id_and_version(self):
        signature = sign_v1_request(self.secret, self.body, self.timestamp, "primary-2026")
        self.assertTrue(
            verify_v1_request(
                self.secret,
                self.body,
                signature,
                self.timestamp,
                "primary-2026",
                "v1",
                now=self.timestamp,
            )
        )
        for key_id, version in (("secondary-2026", "v1"), ("primary-2026", "v2")):
            with self.subTest(key_id=key_id, version=version):
                self.assertFalse(
                    verify_v1_request(
                        self.secret,
                        self.body,
                        signature,
                        self.timestamp,
                        key_id,
                        version,
                        now=self.timestamp,
                    )
                )

    def test_v1_rejects_unsafe_key_identifiers(self):
        for key_id in ("", "space key", "../key", "a" * 65):
            with self.subTest(key_id=key_id):
                with self.assertRaises(ValueError):
                    sign_v1_request(self.secret, self.body, self.timestamp, key_id)

    def test_modified_body_is_rejected(self):
        signature = sign_request(self.secret, self.body, self.timestamp)
        self.assertFalse(
            verify_request(
                self.secret,
                b'{"id":"changed"}',
                signature,
                self.timestamp,
                now=self.timestamp,
            )
        )

    def test_modified_timestamp_is_rejected(self):
        signature = sign_request(self.secret, self.body, self.timestamp)
        self.assertFalse(
            verify_request(
                self.secret,
                self.body,
                signature,
                self.timestamp + 1,
                now=self.timestamp,
            )
        )

    def test_wrong_secret_is_rejected(self):
        signature = sign_request(self.secret, self.body, self.timestamp)
        self.assertFalse(
            verify_request(
                b"another-secret",
                self.body,
                signature,
                self.timestamp,
                now=self.timestamp,
            )
        )

    def test_stale_timestamp_is_rejected(self):
        signature = sign_request(self.secret, self.body, self.timestamp)
        self.assertFalse(
            verify_request(
                self.secret,
                self.body,
                signature,
                self.timestamp,
                now=self.timestamp + 301,
            )
        )

    def test_future_timestamp_outside_tolerance_is_rejected(self):
        signature = sign_request(self.secret, self.body, self.timestamp)
        self.assertFalse(
            verify_request(
                self.secret,
                self.body,
                signature,
                self.timestamp,
                now=self.timestamp - 301,
            )
        )

    def test_malformed_timestamp_is_rejected(self):
        signature = sign_request(self.secret, self.body, self.timestamp)
        for malformed in ("", "1.0", "-1", "abc", "1" * 13):
            with self.subTest(timestamp=malformed):
                self.assertFalse(
                    verify_request(
                        self.secret,
                        self.body,
                        signature,
                        malformed,
                        now=self.timestamp,
                    )
                )

    def test_missing_or_malformed_signature_is_rejected(self):
        for signature in (None, "", "sha256=wrong"):
            with self.subTest(signature=signature):
                self.assertFalse(
                    verify_request(
                        self.secret,
                        self.body,
                        signature,
                        self.timestamp,
                        now=self.timestamp,
                    )
                )

    def test_negative_tolerance_is_rejected(self):
        signature = sign_request(self.secret, self.body, self.timestamp)
        self.assertFalse(
            verify_request(
                self.secret,
                self.body,
                signature,
                self.timestamp,
                now=self.timestamp,
                tolerance_seconds=-1,
            )
        )

    def test_clock_skew_window_is_inclusive_at_both_boundaries(self):
        signature = sign_request(self.secret, self.body, self.timestamp)
        self.assertTrue(
            verify_request(
                self.secret,
                self.body,
                signature,
                self.timestamp,
                now=self.timestamp + 300,
                tolerance_seconds=300,
            )
        )
        self.assertTrue(
            verify_request(
                self.secret,
                self.body,
                signature,
                self.timestamp,
                now=self.timestamp - 300,
                tolerance_seconds=300,
            )
        )

    def test_clock_skew_one_second_outside_window_is_rejected(self):
        signature = sign_request(self.secret, self.body, self.timestamp)
        for current_time in (self.timestamp + 301, self.timestamp - 301):
            with self.subTest(current_time=current_time):
                self.assertFalse(
                    verify_request(
                        self.secret,
                        self.body,
                        signature,
                        self.timestamp,
                        now=current_time,
                        tolerance_seconds=300,
                    )
                )

    def test_zero_tolerance_accepts_only_exact_timestamp(self):
        signature = sign_request(self.secret, self.body, self.timestamp)
        self.assertTrue(
            verify_request(
                self.secret,
                self.body,
                signature,
                self.timestamp,
                now=self.timestamp,
                tolerance_seconds=0,
            )
        )
        self.assertFalse(
            verify_request(
                self.secret,
                self.body,
                signature,
                self.timestamp,
                now=self.timestamp + 1,
                tolerance_seconds=0,
            )
        )

    def test_empty_secret_is_rejected(self):
        with self.assertRaises(ValueError):
            sign_request(b"", self.body, self.timestamp)

    def test_text_body_is_rejected(self):
        with self.assertRaises(TypeError):
            sign_request(self.secret, "text", self.timestamp)

    def test_rfc_4231_case_1_for_raw_hmac_primitive(self):
        secret = bytes.fromhex("0b" * 20)
        body = b"Hi There"
        expected = (
            "sha256=b0344c61d8db38535ca8afceaf0bf12b"
            "881dc200c9833da726e9376c2e32cff7"
        )
        self.assertEqual(sign_payload(secret, body), expected)
        self.assertTrue(verify_signature(secret, body, expected))


if __name__ == "__main__":
    unittest.main()

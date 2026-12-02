import unittest

from webhook_signature import sign_payload, verify_signature


class WebhookSignatureTests(unittest.TestCase):
    def setUp(self):
        self.secret = b"local-test-secret"
        self.body = b'{"event":"build.completed","id":"evt-1"}'

    def test_valid_signature(self):
        signature = sign_payload(self.secret, self.body)
        self.assertTrue(verify_signature(self.secret, self.body, signature))

    def test_modified_body(self):
        signature = sign_payload(self.secret, self.body)
        modified = b'{"event":"build.completed","id":"evt-2"}'
        self.assertFalse(verify_signature(self.secret, modified, signature))

    def test_wrong_secret(self):
        signature = sign_payload(self.secret, self.body)
        self.assertFalse(verify_signature(b"another-secret", self.body, signature))

    def test_malformed_signature(self):
        self.assertFalse(verify_signature(self.secret, self.body, "sha256=wrong"))

    def test_empty_body_can_be_signed(self):
        signature = sign_payload(self.secret, b"")
        self.assertTrue(verify_signature(self.secret, b"", signature))

    def test_empty_secret_is_rejected(self):
        with self.assertRaises(ValueError):
            sign_payload(b"", self.body)

    def test_text_body_is_rejected(self):
        with self.assertRaises(TypeError):
            sign_payload(self.secret, "text")

    def test_rfc_4231_case_1(self):
        # RFC 4231 section 4.2: independent HMAC-SHA256 test vector.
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

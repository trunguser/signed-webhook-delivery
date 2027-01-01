import contextlib
import io
import unittest
from unittest.mock import patch

from webhook_receiver import main


class ReceiverConfigurationTests(unittest.TestCase):
    def test_invalid_socket_timeouts_fail_before_server_start(self):
        for flag in ("--header-read-timeout", "--body-read-timeout"):
            for value in ("0", "-1", "nan", "inf", "60.1", "1e10"):
                with self.subTest(flag=flag, value=value):
                    self._assert_invalid_timeout(flag, value)

    def _assert_invalid_timeout(self, flag, value):
        with (
            patch.dict("os.environ", {"WEBHOOK_SECRET": "test-secret"}, clear=True),
            patch("sys.argv", ["webhook_receiver", flag, value]),
            patch("webhook_receiver.BoundedThreadingHTTPServer") as server,
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as stopped,
        ):
            main()
        self.assertEqual(stopped.exception.code, 2)
        server.assert_not_called()

    def test_explicit_empty_keyring_does_not_enable_legacy_secret(self):
        with (
            patch.dict(
                "os.environ",
                {"WEBHOOK_KEYS": "", "WEBHOOK_SECRET": "legacy-secret"},
                clear=True,
            ),
            patch("sys.argv", ["webhook_receiver"]),
            patch("webhook_receiver.BoundedThreadingHTTPServer") as server,
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as stopped,
        ):
            main()

        self.assertEqual(stopped.exception.code, 2)
        server.assert_not_called()


if __name__ == "__main__":
    unittest.main()

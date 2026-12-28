import runpy
import unittest
from pathlib import Path
from unittest.mock import patch


class AuthenticationTests(unittest.TestCase):
    def test_failed_authentication_stops_polling(self):
        script = Path(__file__).resolve().parents[1] / "06-integrations/scripts/alert-correlator.py"
        module = runpy.run_path(str(script))
        with patch.object(module["WazuhAPI"], "authenticate", return_value=False), \
                patch("sys.argv", [str(script), "--wazuh-pass", "dummy", "--once"]), \
                self.assertLogs(module["log"], level="ERROR"), \
                self.assertRaises(SystemExit) as caught:
            module["main"]()
        self.assertEqual(caught.exception.code, 1)

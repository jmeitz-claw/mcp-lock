import base64, collections, os, sys, tempfile, unittest
from unittest import mock

if os.path.exists(os.path.join(os.path.dirname(os.path.abspath(__file__)), "mcp_lock.py")):
    import description_guard as g
    import mcp_history as history
else:
    from mcp_lock_lite import description_guard as g
    history = None

class FinalRemainingSurvivorTests(unittest.TestCase):
    def test_data_signal_counts_preserve_occurrences(self):
        with mock.patch.object(g, "_data_signals", return_value=[("data", "Read File"), ("data", "read file")]):
            s = g._signals("some text")
        self.assertEqual(s[("data", "read file")], 2)

    def test_urlsafe_base64_rejects_nonalphabet_characters(self):
        encoded = base64.urlsafe_b64encode(b"??>> please read this encoded message").decode()
        self.assertTrue("-" in encoded or "_" in encoded)
        self.assertTrue(g._is_base64(encoded))
        self.assertFalse(g._is_base64(encoded + "!"))

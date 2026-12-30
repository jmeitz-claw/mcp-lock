import contextlib, io, unittest
from mcp_lock_lite import cli

class FinalLiteBroaderTests(unittest.TestCase):
    def test_paid_only_command_message_and_normal_commands(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["history"]), 3)
        self.assertIn("part of the paid MCPLock edition", err.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as cm:
                cli.main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn("1.0.1", out.getvalue())

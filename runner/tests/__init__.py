import os
import tempfile

# Never read or install into the user's real Frida client pool from a test.
os.environ["MALIMITE_FRIDA_CLIENTS"] = tempfile.mkdtemp(prefix="malimite-test-pool-")
os.environ["MALIMITE_FRIDA_AUTO_INSTALL"] = "0"
os.environ.pop("MALIMITE_FRIDA_MATCH", None)
# Fake adb in tests prints status lines without the nonce: do not wait for one.
os.environ["MALIMITE_AGENT_STATUS_WAIT"] = "0"

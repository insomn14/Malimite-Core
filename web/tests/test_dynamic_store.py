"""dynamic.sqlite: created lazily, idempotent, WAL, and the constraints the event path relies on."""
import sqlite3
import tempfile
import unittest
from pathlib import Path

import aiosqlite

from web.app.dynamic import store


class DynamicStoreTests(unittest.IsolatedAsyncioTestCase):
    async def test_creates_tables_in_wal_mode_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            scan_dir = Path(tmp)
            path = await store.ensure_dynamic_store(scan_dir)
            await store.ensure_dynamic_store(scan_dir)  # second call must not fail
            with sqlite3.connect(path) as conn:
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
                version = conn.execute("PRAGMA user_version").fetchone()[0]
            self.assertTrue({"dyn_sessions", "dyn_events", "dyn_flows", "dyn_artifacts", "dyn_verdicts"} <= tables)
            self.assertEqual(mode.lower(), "wal")
            self.assertEqual(version, store.DYNAMIC_SCHEMA_VERSION)

    async def test_event_seq_is_unique_per_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = await store.ensure_dynamic_store(Path(tmp))
            async with aiosqlite.connect(path) as db:
                await db.execute("INSERT INTO dyn_sessions (session_id, scan_id, state, created_at) "
                                 "VALUES ('s1', 'scan', 'created', 0)")
                await db.execute("INSERT INTO dyn_events (session_id, seq, ts_ms, source, kind) "
                                 "VALUES ('s1', 1, 0, 'frida', 'crypto.cipher.init')")
                await db.commit()
                with self.assertRaises(aiosqlite.IntegrityError):
                    await db.execute("INSERT INTO dyn_events (session_id, seq, ts_ms, source, kind) "
                                     "VALUES ('s1', 1, 5, 'frida', 'crypto.cipher.init')")

    async def test_rejects_unknown_session_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = await store.ensure_dynamic_store(Path(tmp))
            async with aiosqlite.connect(path) as db:
                with self.assertRaises(aiosqlite.IntegrityError):
                    await db.execute("INSERT INTO dyn_sessions (session_id, scan_id, state) "
                                     "VALUES ('s2', 'scan', 'exploded')")


if __name__ == "__main__":
    unittest.main()

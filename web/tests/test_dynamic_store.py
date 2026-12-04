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

    async def test_version_2_store_keeps_its_verdicts_and_accepts_refuted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = store.dynamic_db_path(Path(tmp))
            old_ddl = store._DDL.replace("'CONFIRMED', 'REFUTED', ", "'CONFIRMED', ")
            self.assertNotIn("'REFUTED'", old_ddl)
            with sqlite3.connect(path) as conn:
                conn.executescript(old_ddl)
                conn.execute("INSERT INTO dyn_sessions (session_id, scan_id, state, created_at) VALUES ('s1','x','done',1)")
                conn.execute("INSERT INTO dyn_verdicts (session_id, rule_id, verdict, confidence) "
                             "VALUES ('s1','MASTG-TEST-0232','CONFIRMED','HIGH')")
                conn.execute("PRAGMA user_version=2")
            conn.close()
            await store.ensure_dynamic_store(Path(tmp))
            await store.ensure_dynamic_store(Path(tmp))  # the rebuild runs once
            with sqlite3.connect(path) as conn:
                conn.execute("INSERT INTO dyn_verdicts (session_id, rule_id, verdict, confidence) "
                             "VALUES ('s1','MASTG-TEST-0324b','REFUTED','MEDIUM')")
                rows = conn.execute("SELECT rule_id, verdict FROM dyn_verdicts ORDER BY id").fetchall()
                version = conn.execute("PRAGMA user_version").fetchone()[0]
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("INSERT INTO dyn_verdicts (session_id, rule_id, verdict) VALUES ('s1','r','SAFE')")
            conn.close()
            self.assertEqual(rows, [("MASTG-TEST-0232", "CONFIRMED"), ("MASTG-TEST-0324b", "REFUTED")])
            self.assertEqual(version, store.DYNAMIC_SCHEMA_VERSION)
            self.assertNotIn("dyn_verdicts_v2", tables)

    async def test_version_3_store_gains_the_guided_checklist_column_and_keeps_its_sessions(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = store.dynamic_db_path(Path(tmp))
            old_ddl = store._DDL.replace("  checklist_json TEXT,\n", "")
            self.assertNotIn("checklist_json", old_ddl)
            with sqlite3.connect(path) as conn:
                conn.executescript(old_ddl)
                conn.execute("INSERT INTO dyn_sessions (session_id, scan_id, state, mode, created_at) "
                             "VALUES ('s1','x','done','manual',1)")
                conn.execute("PRAGMA user_version=3")
            conn.close()
            await store.ensure_dynamic_store(Path(tmp))
            await store.ensure_dynamic_store(Path(tmp))  # the column is added once
            with sqlite3.connect(path) as conn:
                rows = conn.execute("SELECT session_id, mode, checklist_json FROM dyn_sessions").fetchall()
                version = conn.execute("PRAGMA user_version").fetchone()[0]
            conn.close()
            self.assertEqual(rows, [("s1", "manual", None)])
            self.assertEqual(version, store.DYNAMIC_SCHEMA_VERSION)

    async def test_version_5_store_gains_the_overrides_table(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = store.dynamic_db_path(Path(tmp))
            old_ddl = store._DDL[:store._DDL.index("-- A reviewer's verdict")]
            with sqlite3.connect(path) as conn:
                conn.executescript(old_ddl)
                conn.execute("PRAGMA user_version=5")
            conn.close()
            await store.ensure_dynamic_store(Path(tmp))
            with sqlite3.connect(path) as conn:
                conn.execute("INSERT INTO dyn_verdict_overrides (rule_id, verdict, reason, actor, created_at) "
                             "VALUES ('MASTG-TEST-0232', NULL, 'cleared by hand', 'api-key', 1)")
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("INSERT INTO dyn_verdict_overrides (rule_id, verdict, reason, actor, created_at) "
                                 "VALUES ('r', 'NOT_TESTED', 'not a reviewer verdict', 'api-key', 1)")
                version = conn.execute("PRAGMA user_version").fetchone()[0]
            conn.close()
            self.assertEqual(version, store.DYNAMIC_SCHEMA_VERSION)

    async def test_version_6_store_gains_the_flow_evidence_table(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = store.dynamic_db_path(Path(tmp))
            old_ddl = store._DDL[:store._DDL.index("-- A reviewer attaches one captured flow")]
            with sqlite3.connect(path) as conn:
                conn.executescript(old_ddl)
                conn.execute("PRAGMA user_version=6")
            conn.close()
            await store.ensure_dynamic_store(Path(tmp))
            with sqlite3.connect(path) as conn:
                conn.execute("INSERT INTO dyn_flow_evidence (rule_id, flow_id, session_id, note, actor, created_at) "
                             "VALUES ('MASTG-TEST-0232', 'f1', 's1', 'why', 'api-key', 1)")
                with self.assertRaises(sqlite3.IntegrityError):  # one mark per (rule_id, flow_id)
                    conn.execute("INSERT INTO dyn_flow_evidence (rule_id, flow_id, session_id, actor, created_at) "
                                 "VALUES ('MASTG-TEST-0232', 'f1', 's1', 'api-key', 2)")
                version = conn.execute("PRAGMA user_version").fetchone()[0]
            conn.close()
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

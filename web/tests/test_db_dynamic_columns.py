"""The dynamic columns are added by the same safe-add migration as the triage columns, and
existing rows read exactly as before (nullable, no defaults that change old values)."""
import sqlite3
import tempfile
import unittest

import aiosqlite

from web.app import db


class DynamicColumnMigrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_adds_columns_to_an_old_scan_and_keeps_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = f"{tmp}/scan.sqlite"
            with sqlite3.connect(path) as conn:  # a scan written before dynamic analysis existed
                conn.execute("CREATE TABLE Vulnerabilities (Id INTEGER PRIMARY KEY, RuleId TEXT, Title TEXT)")
                conn.execute("INSERT INTO Vulnerabilities (RuleId, Title) VALUES ('MASTG-TEST-0221', 'ECB')")
            async with aiosqlite.connect(path) as conn:
                await db._ensure_triage_columns(conn)
                await db._ensure_triage_columns(conn)  # idempotent
            with sqlite3.connect(path) as conn:
                cols = {r[1] for r in conn.execute("PRAGMA table_info(Vulnerabilities)")}
                row = conn.execute("SELECT RuleId, Title, DynVerdict, DynSessionId, DynEvidenceRef "
                                   "FROM Vulnerabilities").fetchone()
            self.assertTrue({"DynVerdict", "DynSessionId", "DynEvidenceRef"} <= cols)
            self.assertEqual(row, ("MASTG-TEST-0221", "ECB", None, None, None))


if __name__ == "__main__":
    unittest.main()

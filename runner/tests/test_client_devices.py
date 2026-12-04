"""The runner re-sends its device list when a backend whose devices come and go reports a change."""
import asyncio
import unittest
from unittest.mock import patch

from malimite_runner import client as client_mod


class _Backend:
    device_poll_s = 0.01


class _Manager:
    def __init__(self, lists):
        self.lists = lists

    def devices(self):
        return self.lists.pop(0) if len(self.lists) > 1 else self.lists[0]


class PollDevicesTests(unittest.IsolatedAsyncioTestCase):
    async def _run(self, backend, lists, first):
        c = client_mod.RunnerClient.__new__(client_mod.RunnerClient)
        c._backend = backend
        sent = []
        task = asyncio.create_task(c._poll_devices(_Manager(lists), first, sent.append))
        await asyncio.sleep(0.1)
        task.cancel()
        return sent

    async def test_only_changes_are_sent(self):
        a, b = [{"serial": "agent:a-1"}], []
        sent = await self._run(_Backend(), [a, a, b, b, a], a)
        self.assertEqual(sent, [{"type": "devices", "devices": b}, {"type": "devices", "devices": a}])

    async def test_a_backend_without_polling_sends_nothing(self):
        class Adb:
            device_poll_s = None
        self.assertEqual(await self._run(Adb(), [[], [{"serial": "x"}]], []), [])


if __name__ == "__main__":
    unittest.main()

"""One passkey assertion, one bounded issue, independent of automatic polling."""
import asyncio
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import test_collector as fx
import test_guardian
import test_relogin
import test_ssh_transport as ssh
from sunny_digest.contracts import canonical_digest_bytes, content_hash, validate_digest_upload
from sunny_digest.guardian_ipc import dispatch
from sunny_digest.ssh_transport import SSHTransport


class ManualTransport(fx.FakeTransport):
    async def manual_gate(self, source_id, chat_ids, revoked):
        self.trace.append("manual")
        result = await self.gate(source_id, chat_ids, revoked)
        result["digest"].update(reason="manual", due=True)
        return result


class TestBugManualIssue20261218(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.paths = fx.make_paths(Path(tmp.name))
        fx.seed_locked(self.paths, watch_phase="active")
        self.gateway = fx.FakeGateway(self.paths)
        self.transport = ManualTransport(self.paths, fx.gate())
        self.plan("12:00", "13:00")
        self.models = []
        self.collector = fx.collector_for(self.paths, self.gateway, self.transport, self.models)
        self.a, self.b = fx.CHAT_IDS
        self.messages(101, 202)

    def plan(self, start, end):
        value = self.transport.value
        value.update(timezone="Europe/Moscow", server_time=f"2026-08-04T{start}:00Z")
        value["digest"].update(prepare_not_before=value["server_time"],
                               accept_until=f"2026-08-04T{end}:00Z")

    def messages(self, *tops, empty=False):
        for key, top in zip(fx.CHAT_IDS, tops):
            self.gateway.fetches[key] = fx.FetchResult(
                top, [] if empty else [fx.SelectedMessage(top, 7, fx.NOW, "synthetic")])

    async def run_manual(self, mark=False):
        return await self.collector.run_manual_digest(mark_read=mark)

    async def test_repeat_only_new_positions_and_no_empty_issue(self):
        self.assertEqual((await self.run_manual())["last_result"], "uploaded_digest")
        self.plan("12:05", "13:05")
        self.messages(102, 207)
        self.assertEqual((await self.run_manual())["last_result"], "uploaded_digest")
        first, second = self.transport.digest_uploads
        self.assertIs(first["manual"], True)
        self.assertEqual(second["previous_sha256"], first["content_sha256"])
        self.assertEqual(second["sequence"], 2)
        self.assertEqual([r["start"] for r in self.gateway.fetch_calls], [0, 0, 101, 202])
        ack = self.paths.acknowledged.read_bytes()
        self.messages(102, 207, empty=True)
        self.assertEqual((await self.run_manual(True))["last_result"], "manual_empty")
        self.assertEqual(self.paths.acknowledged.read_bytes(), ack)
        self.assertEqual((len(self.models), len(self.transport.digest_uploads)), (2, 2))
        self.assertEqual(self.gateway.read_batches, [])
        self.assertEqual(self.gateway.peer_tops_calls, 0)
        self.assertFalse(self.paths.pending.exists())

    async def test_read_only_confirmed_ranges_after_receipt(self):
        self.gateway.tops = {self.a: 501, self.b: 502}
        self.gateway.fetches[self.b] = fx.FetchResult(202, [])
        self.transport.lose_digest_ack = True
        self.assertEqual((await self.run_manual(True))["last_result"], "error")
        self.assertEqual(self.gateway.read_batches, [])
        self.assertTrue(self.paths.pending.exists())
        result = await self.run_manual(True)
        self.assertEqual(result["last_result"], "confirmed_manual_digest")
        self.assertEqual(result["read_ack_result"], "read_acked")
        self.assertEqual(self.gateway.read_batches, [[(self.a, fx.PEERS[0], 101)]])
        self.assertEqual(self.gateway.peer_tops_calls, 0)
        self.assertEqual((len(self.models), len(self.transport.digest_uploads)), (1, 1))
        self.assertFalse(self.paths.pending.exists())
        self.assertIsNone(self.collector._read_ack_done)

    async def test_manual_reads_stop_before_larger_pending_morning_target(self):
        state = fx.initial_watch_state("active")
        for row in state["chats"]:
            row.update(scan_through_message_id=500, read_pending_through_message_id=500,
                       read_acked_through_message_id=100)
        fx.atomic_write_json(self.paths.watch_state, state)
        self.collector._write_status(read_ack_result="error", read_ack_error_type="TimeoutError")
        self.gateway.fetches[self.b] = fx.FetchResult(202, [])
        result = await self.run_manual(True)
        self.assertEqual(result["read_ack_result"], "read_acked")
        self.assertIsNone(result["read_ack_error_type"])
        self.assertEqual(self.gateway.read_batches, [[(self.a, fx.PEERS[0], 101)]])
        state["chats"][0]["read_acked_through_message_id"] = 101
        self.assertEqual(json.loads(self.paths.watch_state.read_bytes()), state)

    async def test_unaccepted_pending_reuses_identical_bytes_on_explicit_retry(self):
        with patch.object(self.transport, "upload_digest", side_effect=TimeoutError):
            self.assertEqual((await self.run_manual(True))["last_result"], "error")
        raw = self.paths.pending.read_bytes()
        self.assertEqual(self.gateway.read_batches, [])
        self.assertEqual((await self.run_manual())["last_result"], "uploaded_pending_digest")
        self.assertEqual(canonical_digest_bytes(self.transport.digest_uploads[0]), raw)
        self.assertEqual(len(self.models), 1)
        self.assertEqual(self.gateway.read_batches, [])

    async def test_before_eight_then_normal_morning_then_another_manual(self):
        self.plan("04:30", "05:30")
        self.assertEqual((await self.run_manual())["last_result"], "uploaded_digest")
        self.assertTrue(json.loads(self.paths.acknowledged.read_bytes())["before_morning"])
        self.plan("05:10", "06:45")
        self.transport.value["digest"].update(due=True, reason="due")
        self.messages(120, 220)
        self.assertEqual((await self.collector.run_once())["last_result"], "uploaded_digest")
        self.assertNotIn("before_morning", json.loads(self.paths.acknowledged.read_bytes()))
        self.plan("18:00", "19:00")
        self.messages(135, 225)
        self.assertEqual((await self.run_manual(True))["last_result"], "uploaded_digest")
        self.assertEqual([p.get("manual") for p in self.transport.digest_uploads], [True, None, True])
        self.assertEqual([r["start"] for r in self.gateway.fetch_calls], [0, 0, 101, 202, 120, 220])
        self.assertEqual(self.gateway.peer_tops_calls, 1)

    async def test_last_morning_tick_recovers_early_receipt_and_sends_today(self):
        self.plan("04:30", "05:30")
        self.transport.lose_digest_ack = True
        self.assertEqual((await self.run_manual())["last_result"], "error")
        self.assertTrue(self.paths.pending.exists())
        self.plan("06:43", "06:45")
        self.transport.value["digest"].update(due=True, reason="due")
        self.messages(120, 220)
        self.assertEqual((await self.collector.run_once())["last_result"], "uploaded_digest")
        first, second = self.transport.digest_uploads
        self.assertEqual(second["previous_sha256"], first["content_sha256"])
        self.assertNotIn("manual", second)
        self.assertEqual([r["start"] for r in self.gateway.fetch_calls], [0, 0, 101, 202])
        self.assertFalse(self.paths.pending.exists())

    async def test_morning_never_replays_an_unaccepted_manual_attempt(self):
        self.plan("04:55", "05:55")
        with patch.object(self.transport, "upload_digest", side_effect=TimeoutError):
            self.assertEqual((await self.run_manual())["last_result"], "error")
        self.assertTrue(json.loads(self.paths.pending.read_bytes())["manual"])
        self.plan("05:00", "06:45")
        self.transport.value["digest"].update(due=True, reason="due")
        self.messages(120, 220)
        self.assertEqual((await self.collector.run_once())["last_result"], "uploaded_digest")
        self.assertNotIn("manual", self.transport.digest_uploads[0])
        self.assertEqual(len(self.models), 2)

    async def test_invalid_manual_window_and_automatic_gate_refuse_before_fetch(self):
        for start, end in [("12:00", "13:01"), ("20:30", "21:01"), ("12:00", "12:00")]:
            self.plan(start, end)
            self.assertEqual((await self.run_manual())["last_result"], "error")
        self.plan("12:00", "13:00")
        self.transport.value["digest"].update(due=True, reason="manual")
        self.assertEqual((await self.collector.run_once())["last_result"], "error")
        self.transport.value["digest"]["reason"] = "due"
        self.transport.manual_gate = self.transport.gate
        self.assertEqual((await self.run_manual())["last_result"], "error")
        self.assertEqual(self.gateway.fetch_calls, [])
        self.assertEqual(self.gateway.read_batches, [])

    async def test_manual_marker_is_bound_to_the_hash_and_literal_true(self):
        await self.run_manual()
        payload = self.transport.digest_uploads[0]
        validate_digest_upload(payload)
        with self.assertRaises(ValueError):
            validate_digest_upload({k: v for k, v in payload.items() if k != "manual"})
        for value in (1, False, None, "yes"):
            bad = dict(payload, manual=value)
            del bad["content_sha256"]
            bad["content_sha256"] = content_hash(bad)
            with self.assertRaises(ValueError):
                validate_digest_upload(bad)

    async def test_manual_commands_use_same_pinned_ssh_and_receipt(self):
        plan = copy.deepcopy(self.transport.value)
        plan["digest"].update(due=True, reason="manual")
        await self.run_manual()
        upload = self.transport.digest_uploads[0]
        raw = canonical_digest_bytes(upload)
        transport = SSHTransport(self.paths, {"host": "receiver.example", "port": 22, "user": "root"})
        processes = [ssh.FakeProcess(plan), ssh.FakeProcess(ssh.receipt(upload, "digest"))]
        with patch("sunny_digest.ssh_transport.asyncio.create_subprocess_exec",
                   AsyncMock(side_effect=processes)) as create:
            await transport.manual_gate(fx.SOURCE_ID, fx.CHAT_IDS, asyncio.Event())
            await transport.upload_digest(raw, asyncio.Event())
        self.assertEqual([call.args[-1] for call in create.await_args_list],
                         ["manual-status-v2", "manual-digest-upload-v2"])
        self.assertEqual(processes[1].stdin.data, raw)


class TestManualPasskey(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.case = test_relogin.TestBugLockedTelegram20261218()
        self.addCleanup(self.case.doCleanups)
        await self.case.asyncSetUp()
        self.addAsyncCleanup(self.case.asyncTearDown)
        self.g = self.case.guardian
        self.g.engine.run_manual_digest = AsyncMock(return_value={
            "last_result": "uploaded_digest", "read_ack_result": "read_acked"})
        self.g.engine.run_once = AsyncMock()

    async def pump(self):
        task = asyncio.create_task(self.g.scheduler())
        try:
            async with asyncio.timeout(2):
                while self.g._manual_result == "running":
                    await asyncio.sleep(.01)
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def test_passkey_bound_single_request_and_unchanged_cadence(self):
        with self.assertRaises(PermissionError):
            await dispatch(self.g, "admin", 1002, {"command": "manual_digest", "data": {}})
        await dispatch(self.g, "admin", 1002, {"command": "run_now", "data": {}})
        self.assertIsNone(self.g._manual_request)
        before = self.g._next_tick
        for bad in ({"mark_read": True}, {"mode": "manual"}, {"mark_read": "no"}):
            with self.assertRaises(ValueError):
                await self.case.signed("manual_digest", bad)
        begin = await self.g.begin({"operation": "manual_digest", "payload": {}})
        result = await self.case.signed("manual_digest", {"mark_read": "yes"})
        self.assertEqual(result["manual_result"], "running")
        with self.assertRaises(ValueError):
            await self.case.signed("manual_digest", {})
        await self.pump()
        self.assertEqual(self.g._next_tick, before)
        self.g.engine.run_once.assert_not_called()
        self.g.engine.run_manual_digest.assert_awaited_once_with(mark_read=True)
        self.assertNotIn("manual_result", await self.g.status())
        self.assertEqual((await self.g.status(result["view_token"]))["manual_result"], "read")
        with self.assertRaises(ValueError):
            await self.g.finish({"challenge_id": begin["challenge_id"], "credential":
                test_guardian.assertion(begin["public_key"]["challenge"], self.case.fx.key)})

    async def test_expired_or_revoked_request_never_runs(self):
        await self.case.signed("manual_digest", {})
        self.case.fx.clock.value += 121
        self.g._next_tick = self.case.fx.clock() + 300
        await self.pump()
        self.assertEqual(self.g._manual_result, "expired")
        await self.case.signed("manual_digest", {})
        await self.case.signed("lock", {})
        self.assertIsNone(self.g._manual_request)
        self.assertIsNone(self.g._manual_result)

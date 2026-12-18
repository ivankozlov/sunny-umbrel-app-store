"""One passkey assertion, one bounded issue, independent of automatic polling."""
import asyncio
import copy
import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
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

    async def test_old_tail_survives_lost_receipt_restart_and_morning_then_expires(self):
        # A long outage followed by a partial manual issue. Even a second
        # partial issue must keep the original floor, only for the busy chat.
        cursors = {self.a: 1, self.b: 0}
        fx.seed_digest_ack(self.paths, digest_date="2026-06-15", cursors=cursors)
        self.transport.value = fx.gate(digest_sequence=2, digest_previous="c" * 64,
                                       digest_cursors=cursors)
        self.plan("04:30", "05:30")
        rows = [SimpleNamespace(id=n, peer_id=self.a, date=fx.NOW - timedelta(days=40),
                                message=f"row-{n} " + "x" * 1400, sender_id=7,
                                sender=None, post_author=None, entities=[])
                for n in range(1, 155)]
        rows[0].date = fx.NOW - timedelta(days=55)
        gateway = fx.TestBugDigestFairPromptBudget20260927._selector_gateway(
            {self.a: rows, self.b: []})
        gateway.boundary_cursor = AsyncMock(wraps=gateway.boundary_cursor)
        self.collector = fx.collector_for(self.paths, gateway, self.transport, self.models)
        self.transport.lose_digest_ack = True
        with patch("sunny_digest.guardian_engine.MAX_DAILY_DIGEST_BATCHES", 1):
            self.assertEqual((await self.run_manual())["last_result"], "error")
            self.assertEqual(fx.read_json(self.paths.acknowledged)["sequence"], 1)
            self.collector = fx.collector_for(self.paths, gateway, self.transport, self.models)
            self.plan("05:10", "06:45")
            self.transport.value["digest"].update(due=True, reason="due")
            self.assertEqual((await self.collector.run_once())["last_result"], "uploaded_digest")
            self.plan("12:00", "13:00")
            self.assertEqual((await self.run_manual())["last_result"], "uploaded_digest")
        self.assertEqual([msg.message_id for batch, *_ in self.models
                          for chat in batch for msg in chat.messages], list(range(2, 155)))
        self.assertEqual([item["digest"].endswith("Продолжу в следующем выпуске.")
                          for item in self.transport.digest_uploads], [True, True, False])
        self.assertEqual((await self.run_manual())["last_result"], "manual_empty")
        times = [call.args[2] for call in gateway.boundary_cursor.await_args_list]
        self.assertEqual(times[0], fx.NOW.replace(hour=4) - timedelta(days=52))
        self.assertEqual(times[::2], [times[0], times[0], times[0], times[-1]])
        self.assertEqual(times[3], fx.NOW.replace(hour=5, minute=10) - timedelta(hours=72))
        self.assertEqual(times[-1], fx.NOW.replace(hour=12, minute=0) - timedelta(hours=72))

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

    async def test_topic_failure_keeps_receipt_and_does_not_authorize_an_empty_retry(self):
        self.gateway.topic_failures = [self.a]
        self.gateway.fetches[self.b] = fx.FetchResult(202, [])
        result = await self.run_manual(True)
        self.assertEqual(result["last_result"], "uploaded_digest")
        self.assertEqual(result["read_ack_result"], "read_ack_partial")
        self.assertEqual(result["failed_chat_count"], 1)
        self.assertEqual(self.gateway.topic_batches, [[(self.a, 101)]])
        self.messages(101, 202, empty=True)
        self.assertEqual((await self.run_manual(True))["last_result"], "manual_empty")
        self.assertEqual(len(self.gateway.topic_batches), 1)
        self.assertEqual(self.gateway.peer_tops_calls, 0)
        self.assertEqual(len(self.transport.digest_uploads), 1)

    async def test_unaccepted_pending_reuses_identical_bytes_on_explicit_retry(self):
        with patch.object(self.transport, "upload_digest", side_effect=TimeoutError):
            self.assertEqual((await self.run_manual(True))["last_result"], "error")
        raw = self.paths.pending.read_bytes()
        self.assertEqual(self.gateway.read_batches, [])
        self.assertEqual((await self.run_manual())["last_result"], "uploaded_pending_digest")
        self.assertEqual(canonical_digest_bytes(self.transport.digest_uploads[0]), raw)
        self.assertEqual(len(self.models), 1)
        self.assertEqual(self.gateway.read_batches, [])

    async def test_partial_retry_keeps_metadata_local_and_both_notes_after_byte_trim(self):
        cursors = {self.a: 90, self.b: 200}
        fx.seed_digest_ack(self.paths, digest_date="2026-08-03", cursors=cursors)
        self.transport.value = fx.gate(digest_sequence=2, digest_previous="c" * 64,
                                       digest_cursors=cursors)
        self.plan("12:00", "13:00")
        self.transport.value["digest"]["max_upload_bytes"] = 2048
        self.gateway.boundary[self.a] = 100
        self.gateway.fetches[self.a] = [
            fx.FetchResult(101, self.gateway.fetches[self.a].messages, True),
            fx.FetchResult(101, [], True),
        ]
        self.collector.digest_function = AsyncMock(return_value="Важная строка\n" * 1200)
        with patch("sunny_digest.guardian_engine.MAX_DAILY_DIGEST_BATCHES", 1), patch.object(
                self.transport, "upload_digest", side_effect=TimeoutError) as send:
            self.assertEqual((await self.run_manual())["last_result"], "error")
        wire = send.await_args.args[0]
        self.assertLessEqual(len(wire), 2048)
        self.assertNotIn("continuation", json.loads(wire))
        digest = json.loads(wire)["digest"]
        self.assertTrue(digest.startswith(fx.DIGEST_SKIP_NOTE_HEAD))
        self.assertIn(fx.DIGEST_TRUNCATION_NOTE, digest)
        self.assertTrue(digest.endswith("\n\nПродолжу в следующем выпуске."))
        pending = fx.read_json(self.paths.pending)
        self.assertEqual(set(pending["continuation"]["floors"]), {str(self.a)})
        bad = copy.deepcopy(pending)
        bad["continuation"]["floors"][str(self.a)] = "2001-01-01T00:00:00+00:00"
        fx.atomic_write_json(self.paths.pending, bad)
        self.assertEqual((await self.run_manual())["last_result"], "error")
        self.assertFalse(self.transport.digest_uploads)
        fx.atomic_write_json(self.paths.pending, pending)
        self.assertEqual((await self.run_manual())["last_result"], "uploaded_pending_digest")
        self.assertEqual(canonical_digest_bytes(self.transport.digest_uploads[0]), wire)
        self.collector.digest_function.assert_awaited_once()
        ack = fx.read_json(self.paths.acknowledged)
        self.assertEqual(ack["continuation"]["floors"], pending["continuation"]["floors"])
        self.assertNotIn("retry", ack["continuation"])
        ack["continuation"]["floors"].clear()
        fx.atomic_write_json(self.paths.acknowledged, ack)
        with self.assertRaisesRegex(ValueError, "continuation"):
            self.collector._load_digest_ack(fx.SOURCE_ID, fx.CHAT_IDS)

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

    async def test_expired_unaccepted_partial_rebuilds_from_the_original_floor(self):
        self.plan("04:00", "05:00")
        self.gateway.fetches[self.a] = [
            fx.FetchResult(101, self.gateway.fetches[self.a].messages, True),
            fx.FetchResult(101, [], True),
        ]
        with patch("sunny_digest.guardian_engine.MAX_DAILY_DIGEST_BATCHES", 1), patch.object(
                self.transport, "upload_digest", side_effect=TimeoutError):
            self.assertEqual((await self.run_manual())["last_result"], "error")
        self.assertFalse(self.paths.acknowledged.exists())
        self.assertTrue(fx.read_json(self.paths.pending)["continuation"])
        # A rebuilt issue can fit entirely but still fail to reach the receiver.
        self.plan("05:05", "06:05")
        self.messages(111, 222)
        with patch.object(self.transport, "upload_digest", side_effect=TimeoutError):
            self.assertEqual((await self.run_manual())["last_result"], "error")
        self.plan("06:10", "06:45")
        self.transport.value["digest"].update(due=True, reason="due")
        collector = fx.collector_for(self.paths, self.gateway, self.transport, self.models)
        self.assertEqual((await collector.run_once())["last_result"], "uploaded_digest")
        self.assertEqual(self.gateway.boundary_calls, self.gateway.boundary_calls[:2] * 3)
        self.assertEqual([row["start"] for row in self.gateway.fetch_calls[-2:]], [0, 0])
        self.assertNotIn("continuation", fx.read_json(self.paths.acknowledged))
        self.assertNotIn("manual", self.transport.digest_uploads[0])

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
        # The nested fixture has no asyncio runner of its own. Register its
        # cleanups on the running case so TemporaryDirectory is closed here.
        self.case.addCleanup = self.addCleanup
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

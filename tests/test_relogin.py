"""Offline recovery of a revoked locked session, incident 763."""
import asyncio
import hashlib
import json
import unittest
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import test_guardian as fixture
from test_collector import gate, initial_watch_state
from sunny_digest.console import bind_owner
from sunny_digest.guardian_engine import Collector, DIGEST_ACKNOWLEDGED_SCHEMA
from sunny_digest.guardian_ipc import dispatch
from sunny_digest.models import PeerSpec
from sunny_digest.storage import atomic_write_json, read_json
from sunny_digest.telegram_gateway import TelethonGateway


START = {"step": "start", "phone": "+15551234567", "removed": "yes", "dialogs": "yes"}
QR = {"step": "qr", "nonce": "d" * 64, "removed": "yes", "dialogs": "yes"}
QR_URL = "tg://login?token=" + "synthetic_fixture_" * 3
CODE = {"step": "code", "code": "78412"}
PASSWORD = {"step": "password", "password": "test-password-canary"}


def owner_pin(source, user=123):
    return {"source_id": source, "sha256": hashlib.sha256(
        f"sunny-relogin-v1:{source}:{user}".encode()).hexdigest()}


class TestBugLockedTelegram20261218(unittest.IsolatedAsyncioTestCase):
    """The setup commands cannot and must not reopen an existing chat lock."""

    async def asyncSetUp(self):
        self.fx = fixture.GuardianTests()
        self.fx.setUp()
        self.addCleanup(self.fx.tearDown)
        self.runtime = fixture.FakeVPNRuntime(None)
        self.gateway = fixture.SetupGateway(None)
        self.probe = AsyncMock(side_effect=[False, True])
        self.gate = AsyncMock(return_value=gate())
        self.resolved = {**fixture.VPN_NODE, "server": "8.8.8.8"}
        def create(paths, **_):
            return Collector(
                paths, clock=lambda: fixture.NOW, monotonic=self.fx.clock,
                vpn_runtime_factory=lambda _: self.runtime,
                gateway_factory=lambda *_: self.gateway,
                transport_factory=lambda *_: SimpleNamespace(gate=self.gate),
                subscription_fetcher=AsyncMock(return_value=[dict(fixture.VPN_NODE)]),
                telegram_probe_function=self.probe,
                node_resolver=lambda nodes: [self.resolved])
        self.create = create
        self.guardian = self.fx.guardian(create)
        await self.fx.bootstrap(self.guardian)
        await self.fx.unlock(self.guardian)
        await self.signed("configure", fixture.configure_payload("https://subscription.example/vless"))
        engine = self.guardian.engine
        self.paths = engine.paths
        await engine.send_code(START["phone"])
        await engine.submit_code("12345")
        await engine.resolve_chat_links(["https://t.me/one/1", "https://t.me/two/1"])
        await self.signed("select_chats", {
            "selection_id": read_json(self.paths.dialog_candidates)["selection_id"],
            "chat_ids": fixture.CHAT_IDS})
        engine._write_node_origin("vpn.example.com")
        self.settings = read_json(self.paths.settings)
        self.source = self.settings["source_id"]
        self.watch = {**initial_watch_state("active"), "source_id": self.source}
        atomic_write_json(self.paths.watch_state, self.watch)
        self.ack = {"schema": DIGEST_ACKNOWLEDGED_SCHEMA, "source_id": self.source,
                    "sequence": 62, "content_sha256": "c" * 64, "digest_date": "2026-08-03",
                    "cursors": self.watch["monitor_cursors"]}
        atomic_write_json(self.paths.acknowledged, self.ack)
        self.gate.return_value = gate(digest_sequence=63, digest_previous="c" * 64,
                                      digest_cursors={r["chat_id"]: r["through_message_id"]
                                                      for r in self.ack["cursors"]})
        self.pin = self.fx.paths.private_dir / "telegram-owner.json"
        self.binding = json.dumps(owner_pin(self.source)).encode()
        bind_owner(self.fx.paths, self.binding, apply=True)
        self.old = self.guardian.vault.snapshot["records"]
        from telethon.sessions import StringSession
        from telethon.crypto import AuthKey
        session = StringSession(engine._session_text())
        session.auth_key = AuthKey(data=b"y" * 256)
        self.new = session.save()
        self.gateway.send_code = AsyncMock(return_value=(self.new, "one-time-canary"))
        self.gateway.authorize_relogin = AsyncMock(return_value=(self.new, False))
        self.gateway.logout_candidate = AsyncMock(return_value=True)
        self.refreshed = {p.telegram_chat_id(): PeerSpec(p.kind, p.peer_id, -777)
                          for p in fixture.PEERS}
        self.gateway.recover_peers = AsyncMock(return_value=self.refreshed)
        self.guardian._boottime = self.fx.clock

    async def asyncTearDown(self):
        await self.guardian.close()

    async def signed(self, operation, payload):
        begin = await self.guardian.begin({"operation": operation, "payload": payload})
        return await self.guardian.finish({
            "challenge_id": begin["challenge_id"],
            "credential": fixture.assertion(begin["public_key"]["challenge"], self.fx.key)})

    async def step(self, payload):
        return await self.signed("telegram_relogin", payload)

    async def qr_step(self, view, payload=QR):
        begin = await self.guardian.begin({"operation": "telegram_relogin", "payload": payload,
                                           "view_token": view})
        return await self.guardian.finish({
            "challenge_id": begin["challenge_id"],
            "credential": fixture.assertion(begin["public_key"]["challenge"], self.fx.key)})

    async def frame(self, view, nonce=QR["nonce"], role="admin", uid=1002):
        return await dispatch(self.guardian, role, uid, {"command": "qr_frame",
                              "data": {"nonce": nonce, "view_token": view}})

    async def test_qr_scoped_to_signing_tab_and_hidden_from_status(self):
        view = self.guardian._issue_view()
        other = self.guardian._issue_view()
        self.assertEqual(await self.frame(view), {})
        shown = asyncio.Event()
        scanned = asyncio.Event()
        async def scan(show, check):
            check()
            show(self.new, QR_URL, fixture.NOW + timedelta(seconds=30))
            shown.set()
            await scanned.wait()
            show(self.new, None, None)
            return self.new, False
        self.gateway.authorize_qr = AsyncMock(side_effect=scan)
        task = asyncio.create_task(self.qr_step(view))
        try:
            await asyncio.wait_for(shown.wait(), 5)
            frame = await self.frame(view)
            self.assertEqual(set(frame), {"rows", "expires_in"})
            self.assertTrue(all(set(line) == {"0", "1"} for line in frame["rows"]))
            self.assertTrue(21 <= len(frame["rows"]) <= 97)
            self.assertEqual(frame["expires_in"], 30)
            self.assertFalse(self.guardian._view_valid(view))
            self.assertEqual(await self.frame(other), {})
            self.assertEqual(await self.frame(view, "f" * 64), {})
            with self.assertRaisesRegex(ValueError, "jobs identity is invalid"):
                await self.frame(view, role="jobs", uid=1001)
            for uid in (1001, 1000):
                with self.assertRaises(PermissionError):
                    await self.frame(view, uid=uid)
            for token in (None, view, other):
                result = await self.guardian.status(token)
                self.assertNotIn("rows", result)
                self.assertFalse(result["view_authorized"])
        finally:
            scanned.set()
            result = await task
        self.assertEqual(result["relogin_stage"], "done")
        self.assertEqual(await self.frame(view), {})
        self.assertNotIn("rows", result)
        self.assertNotIn(QR_URL, json.dumps(result))
        self.assertNotIn(QR["nonce"], json.dumps(result))
        self.gateway.send_code.assert_not_called()
        self.assertEqual(self.gateway.recover_peers.await_count, 1)
        self.assertEqual(read_json(self.paths.watch_state), self.watch)
        self.assertEqual(read_json(self.paths.acknowledged), self.ack)
        self.assertEqual(self.guardian.engine._session_text(), self.new)

    async def test_qr_needs_live_view_signed_consent_binding_and_lost_device(self):
        view = self.guardian._issue_view()
        self.gateway.authorize_qr = AsyncMock()
        for invalid in ({**QR, "nonce": "bad"}, {**QR, "nonce": None}, {**QR, "dialogs": "no"},
                        {**QR, "removed": "no"}, {**QR, "phone": START["phone"]}, {**QR, "view_hash": "e"*64}):
            with self.assertRaises(ValueError):
                await self.qr_step(view, invalid)
        with self.assertRaises(ValueError):
            await self.step(QR)
        with self.assertRaises(ValueError):
            await self.qr_step("not-a-view")
        atomic_write_json(self.pin, owner_pin("wrong-source"))
        with self.assertRaises(ValueError):
            await self.qr_step(view)
        atomic_write_json(self.pin, owner_pin(self.source))
        self.probe.side_effect = [True]
        self.assertEqual((await self.qr_step(view))["relogin_error"], "still_active")
        self.gateway.authorize_qr.assert_not_called()
        self.gateway.recover_peers.assert_not_called()

    async def test_qr_2fa_keeps_only_candidate_until_new_signed_password(self):
        self.gateway.authorize_qr = AsyncMock(return_value=(self.new, True))
        result = await self.qr_step(self.guardian._issue_view())
        self.assertEqual(result["relogin_stage"], "password")
        self.assertEqual(self.old, self.guardian.vault.snapshot["records"])
        self.gateway.recover_peers.assert_not_called()
        self.assertEqual((await self.step(PASSWORD))["relogin_stage"], "done")
        self.assertEqual(self.gateway.authorize_relogin.await_args.args[:3], (self.new, "", ""))
        self.assertEqual(self.gateway.recover_peers.await_count, 1)

    async def test_qr_aborted_attempt_cannot_be_replayed_or_keep_showing_a_frame(self):
        view = self.guardian._issue_view()
        shown = asyncio.Event()
        async def stalled(show, check):
            show(self.new, QR_URL, fixture.NOW + timedelta(seconds=30))
            shown.set()
            await asyncio.Event().wait()
        self.gateway.authorize_qr = AsyncMock(side_effect=stalled)
        task = asyncio.create_task(self.qr_step(view))
        await asyncio.wait_for(shown.wait(), 5)
        self.assertTrue(await self.frame(view))
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(await self.frame(view), {})
        self.gateway.logout_candidate.assert_awaited_once_with(self.new)
        with self.assertRaises(ValueError):
            await self.qr_step(view)
        self.gateway.authorize_qr.assert_awaited_once()
        self.gateway.recover_peers.assert_not_called()
        self.assertFalse(self.runtime.ready)

    async def test_only_the_signing_tab_can_dismiss_an_unscanned_qr(self):
        view = self.guardian._issue_view()
        shown = asyncio.Event()
        async def stalled(show, check):
            show(self.new, QR_URL, fixture.NOW + timedelta(seconds=30))
            shown.set()
            await asyncio.Event().wait()
        self.gateway.authorize_qr = AsyncMock(side_effect=stalled)
        async def dismiss(token, nonce):
            return await dispatch(self.guardian, "admin", 1002, {"command": "qr_dismiss",
                                  "data": {"nonce": nonce, "view_token": token}})
        task = asyncio.create_task(self.qr_step(view))
        try:
            await asyncio.wait_for(shown.wait(), 5)
            self.assertEqual(await dismiss("wrong", QR["nonce"]), {})
            self.assertEqual(await dismiss(view, "f" * 64), {})
            self.assertTrue(await self.frame(view))
            self.assertEqual(await dismiss(view, QR["nonce"]), {})
            self.assertEqual(await self.frame(view), {})
            self.assertEqual(await dismiss(view, QR["nonce"]), {})
            result = await asyncio.wait_for(task, 5)
        finally:
            if not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        self.assertEqual(result["relogin_error"], "qr_cancelled")
        self.assertEqual(result["relogin_stage"], "start")
        self.gateway.logout_candidate.assert_awaited_once_with(self.new)
        self.gateway.recover_peers.assert_not_called()
        self.assertEqual(self.old, self.guardian.vault.snapshot["records"])
        self.assertFalse(self.runtime.ready)

    async def test_qr_expired_view_during_passkey_does_not_contact_telegram(self):
        view = self.guardian._issue_view()
        self.fx.clock.value += 890
        begin = await self.guardian.begin({"operation": "telegram_relogin", "payload": QR,
                                           "view_token": view})
        self.fx.clock.value += 11
        with self.assertRaisesRegex(ValueError, "QR view expired"):
            await self.guardian.finish({
                "challenge_id": begin["challenge_id"],
                "credential": fixture.assertion(begin["public_key"]["challenge"], self.fx.key)})
        self.gate.assert_not_called()
        self.probe.assert_not_called()

    async def test_qr_expiration_discards_image_and_logs_out_only_candidate(self):
        view = self.guardian._issue_view()
        async def timeout(show, check):
            show(self.new, QR_URL, fixture.NOW + timedelta(seconds=30))
            self.fx.clock.value += 31
            self.assertEqual(await self.frame(view), {})
            raise TimeoutError
        self.gateway.authorize_qr = AsyncMock(side_effect=timeout)
        result = await self.qr_step(view)
        self.assertEqual(result["relogin_error"], "qr_expired")
        self.assertEqual(await self.frame(view), {})
        self.gateway.logout_candidate.assert_awaited_once_with(self.new)
        self.assertEqual(self.old, self.guardian.vault.snapshot["records"])
        self.gateway.recover_peers.assert_not_called()

    async def test_qr_wrong_owner_does_not_replace_original(self):
        self.gateway.authorize_qr = AsyncMock(return_value=(self.new, False))
        self.gateway.recover_peers.side_effect = PermissionError("wrong account")
        result = await self.qr_step(self.guardian._issue_view())
        self.assertEqual(result["relogin_error"], "account")
        self.gateway.logout_candidate.assert_awaited_once_with(self.new)
        self.assertEqual(self.old, self.guardian.vault.snapshot["records"])

    async def test_passkey_2fa_exact_peers_and_restart(self):
        with self.assertRaises(RuntimeError):
            await self.guardian.engine.send_code(START["phone"])
        self.gateway.authorize_relogin.side_effect = [(self.new, True), (self.new, False)]
        self.assertEqual((await self.step(START))["relogin_stage"], "code")
        self.gateway.send_code.assert_awaited_once_with("", START["phone"])
        self.assertEqual((await self.step(CODE))["relogin_stage"], "password")
        self.assertEqual(self.old, self.guardian.vault.snapshot["records"])
        self.gateway.recover_peers.assert_not_called()
        result = await self.step(PASSWORD)
        self.assertEqual(result["relogin_stage"], "done")
        self.assertNotIn("relogin_stage", await self.guardian.status())
        self.assertFalse(self.runtime.ready)
        self.assertEqual(self.probe.await_count, 2)
        self.assertEqual(self.gateway.recover_peers.await_count, 1)
        session, ids, matches, _ = self.gateway.recover_peers.await_args.args
        self.assertEqual((session, ids), (self.new, fixture.CHAT_IDS))
        self.assertTrue(matches(123))
        self.assertFalse(matches(456))
        self.assertFalse(matches("123"))
        self.assertEqual(read_json(self.paths.vpn_active_node), self.resolved)
        self.assertEqual(read_json(self.paths.watch_state), self.watch)
        updated = read_json(self.paths.settings)
        for row in updated["chats"]:
            self.assertEqual(row["peer"]["access_hash"], -777)
            row["peer"] = next(r["peer"] for r in self.settings["chats"] if r["chat_id"] == row["chat_id"])
        self.assertEqual(updated, self.settings)
        changed = {k for k, v in self.old.items() if self.guardian.vault.snapshot["records"].get(k) != v}
        self.assertEqual(changed, {"telegram.session.txt", "settings.json", "mihomo/active-node.json"})
        self.assertEqual(set(self.old), set(self.guardian.vault.snapshot["records"]))
        for value in (START["phone"], CODE["code"], PASSWORD["password"], "one-time-canary", self.new):
            self.assertNotIn(value, json.dumps(result))
            self.assertNotIn(value.encode(), self.guardian.vault.path.read_bytes())
        await self.guardian.close()
        self.guardian = self.fx.guardian(self.create)
        await self.fx.unlock(self.guardian)
        self.assertEqual(self.guardian.engine._session_text(), self.new)
        self.assertEqual(read_json(self.paths.acknowledged), self.ack)
        self.gateway.logout_candidate.assert_not_called()

    async def test_binding_confirmation_and_direct_ipc_fail_closed(self):
        for missing in ("removed", "dialogs"):
            with self.assertRaises(ValueError):
                await self.step({k: v for k, v in START.items() if k != missing})
        with self.assertRaises(PermissionError):
            await dispatch(self.guardian, "admin", 1002, {"command": "telegram_relogin", "data": START})
        atomic_write_json(self.pin, owner_pin("wrong-source"))
        with self.assertRaises(ValueError):
            await self.step(START)
        self.gateway.send_code.assert_not_called()
        self.probe.assert_not_called()

    async def test_console_binding_is_source_specific_and_exclusive(self):
        self.pin.unlink()
        bind_owner(self.fx.paths, self.binding)
        self.assertFalse(self.pin.exists())
        with self.assertRaises(ValueError):
            bind_owner(self.fx.paths, json.dumps(owner_pin("22345678-1234-4678-9234-567812345678")), apply=True)
        with self.assertRaises(ValueError):
            await self.step(START)
        bind_owner(self.fx.paths, self.binding, apply=True)
        bind_owner(self.fx.paths, self.binding, apply=True)
        with self.assertRaises(ValueError):
            bind_owner(self.fx.paths, json.dumps(owner_pin(self.source, 999)), apply=True)
        self.assertEqual(read_json(self.pin), owner_pin(self.source))
        self.pin.chmod(0o644)
        with self.assertRaises(ValueError):
            await self.step(START)

    async def test_cancel_drops_pending_without_calling_telegram(self):
        await self.step(START)
        result = await self.step({"step": "cancel"})
        self.assertEqual(result["relogin_stage"], "start")
        self.assertEqual(self.old, self.guardian.vault.snapshot["records"])
        self.gateway.authorize_relogin.assert_not_called()
        self.assertEqual(self.gate.await_count, 1)

    async def test_cannot_change_pin_or_session_between_steps(self):
        await self.step(START)
        atomic_write_json(self.pin, owner_pin(self.source, 456))
        with self.assertRaises(ValueError):
            await self.step(CODE)
        self.gateway.authorize_relogin.assert_not_called()
        atomic_write_json(self.pin, owner_pin(self.source))
        self.gateway.authorize_relogin.return_value = (self.guardian.engine._session_text(), False)
        await self.step(CODE)
        self.gateway.logout_candidate.assert_not_called()
        self.gateway.recover_peers.assert_not_called()

    async def test_code_only_success_preserves_idle_schedule(self):
        before = self.guardian._next_tick
        await self.step(START)
        result = await self.step(CODE)
        self.assertEqual(result["relogin_stage"], "done")
        self.assertFalse(result["relogin_check_device"])
        self.assertEqual(self.guardian._next_tick, before)
        self.assertFalse(self.guardian._service_requested)
        self.assertEqual(self.gateway.authorize_relogin.await_count, 1)
        self.assertEqual(read_json(self.paths.watch_state), self.watch)

    async def test_live_old_session_is_never_replaced(self):
        self.probe.side_effect = [True]
        result = await self.step(START)
        self.assertEqual(result["relogin_error"], "still_active")
        self.assertEqual(self.old, self.guardian.vault.snapshot["records"])
        self.gateway.send_code.assert_not_called()

    async def test_incomplete_groups_close_only_candidate_and_never_repeat(self):
        self.refreshed.pop(fixture.CHAT_IDS[0])
        await self.step(START)
        result = await self.step(CODE)
        self.assertEqual(result["relogin_error"], "groups")
        self.gateway.logout_candidate.assert_awaited_once_with(self.new)
        self.assertEqual(self.old, self.guardian.vault.snapshot["records"])
        with self.assertRaises(ValueError):
            await self.step(CODE)
        self.assertEqual(self.gateway.recover_peers.await_count, 1)

    async def test_unconfirmed_cleanup_survives_restart_and_reset(self):
        self.gateway.recover_peers.side_effect = PermissionError("private canary")
        self.gateway.logout_candidate.return_value = False
        await self.step(START)
        result = await self.step(CODE)
        self.assertEqual(result["relogin_error"], "account")
        self.assertTrue(result["relogin_check_device"])
        self.assertNotIn("private canary", json.dumps(result))
        await self.guardian.close()
        self.guardian = self.fx.guardian(self.create)
        result = await self.fx.unlock(self.guardian)
        self.assertTrue(result["relogin_check_device"])
        self.gateway.logout = AsyncMock(return_value=True)
        result = await self.signed("revoke_and_reset", {})
        self.assertTrue(result["revocation_required"])

    async def test_expiry_and_other_policy_changes_discard_login(self):
        await self.step(START)
        self.fx.clock.value += 601
        with self.assertRaises(ValueError):
            await self.step(CODE)
        self.gateway.authorize_relogin.assert_not_called()
        self.probe.side_effect = [False]
        await self.step(START)
        await self.signed("change_passphrase", {"value": "a new synthetic phrase"})
        with self.assertRaises(ValueError):
            await self.step(CODE)

    async def test_gate_rollback_stops_before_telegram(self):
        self.gate.return_value = gate(monitor_sequence=7)
        self.assertEqual((await self.step(START))["relogin_error"], "gate")
        self.gate.return_value = gate(digest_sequence=1)
        self.assertEqual((await self.step(START))["relogin_error"], "gate")
        self.probe.assert_not_called()
        self.gateway.send_code.assert_not_called()

    async def test_interrupted_send_requires_device_check(self):
        self.gateway.send_code.side_effect = RuntimeError("fast authorization")
        result = await self.step(START)
        self.assertTrue(result["relogin_check_device"])
        self.assertEqual(result["relogin_error"], "send")
        self.assertEqual(self.guardian.engine._session_text(), fixture.valid_string_session())

    async def test_new_probe_failure_preserves_canonical_state(self):
        self.probe.side_effect = [False, False]
        await self.step(START)
        self.assertEqual((await self.step(CODE))["relogin_error"], "probe")
        self.gateway.recover_peers.assert_not_called()
        self.gateway.logout_candidate.assert_awaited_once_with(self.new)
        self.assertEqual(self.old, self.guardian.vault.snapshot["records"])

    async def test_unknown_commit_does_not_log_out_possible_new_session(self):
        await self.step(START)
        vault = self.guardian.vault
        update = vault.update
        def fail(snapshot):
            if snapshot["records"]["telegram.session.txt"] != self.old["telegram.session.txt"]:
                vault.close()
                raise OSError("ambiguous fsync")
            update(snapshot)
        with patch.object(vault, "update", side_effect=fail), self.assertRaises(OSError):
            await self.step(CODE)
        self.assertTrue(self.guardian.exit_requested.is_set())
        self.gateway.logout_candidate.assert_not_called()


class TestReloginPeerScope(unittest.IsolatedAsyncioTestCase):
    async def test_real_telethon_connect_does_not_sync_updates_before_owner_check(self):
        """Only stub MTProto transport. Exercise Telethon's real connection hooks."""
        from telethon import functions, types
        gateway = TelethonGateway(12345, "a" * 32, {
            "proxy_type": "socks5", "addr": "127.0.0.1", "port": 7891, "rdns": True})
        original = gateway._client
        requests = []

        async def send(request, **_):
            while hasattr(request, "query"):
                request = request.query
            requests.append(type(request))
            if isinstance(request, functions.help.GetConfigRequest):
                return None
            if isinstance(request, functions.users.GetUsersRequest):
                return [types.User(id=999, is_self=True, bot=False, access_hash=77)]
            if isinstance(request, functions.updates.GetStateRequest):
                return types.updates.State(pts=2, qts=1, date=fixture.NOW, seq=1, unread_count=0)
            if isinstance(request, functions.auth.LogOutRequest):
                return types.auth.LoggedOut()
            self.fail(f"unexpected Telegram RPC {type(request).__name__}")

        def offline(session):
            client = original(session)
            client._sender.connect = AsyncMock(return_value=True)
            client._sender.send = send
            return client

        text = fixture.valid_string_session()
        with patch.object(gateway, "_client", side_effect=offline):
            self.assertTrue(await gateway.probe_authorization(text))
            with self.assertRaises(PermissionError):
                await gateway.recover_peers(text, fixture.CHAT_IDS, lambda uid: uid == 123, lambda: None)
            self.assertTrue(await gateway.logout_candidate(text))
        self.assertEqual(requests.count(functions.help.GetConfigRequest), 3)
        self.assertEqual(requests.count(functions.auth.LogOutRequest), 1)

    async def test_login_rpc_never_fetches_updates_or_dialogs(self):
        from telethon import functions, types
        from telethon.errors import SessionPasswordNeededError
        gateway = TelethonGateway(12345, "a" * 32, {
            "proxy_type": "socks5", "addr": "127.0.0.1", "port": 7891, "rdns": True})
        client = AsyncMock(side_effect=[SessionPasswordNeededError(request=None),
                                        object(), types.auth.Authorization(user=types.User(id=123))])
        client.session = SimpleNamespace(save=lambda: "candidate")
        with patch.object(gateway, "_client", return_value=client), patch(
                "telethon.password.compute_check", return_value=object()):
            self.assertEqual(await gateway.authorize_relogin(
                "candidate", START["phone"], "hash", lambda: None, code=CODE["code"]), ("candidate", True))
            self.assertEqual(await gateway.authorize_relogin(
                "candidate", "", "", lambda: None, password=PASSWORD["password"]), ("candidate", False))
        requests = [item.args[0] for item in client.await_args_list]
        self.assertEqual([type(item) for item in requests], [
            functions.auth.SignInRequest, functions.account.GetPasswordRequest,
            functions.auth.CheckPasswordRequest])
        self.assertEqual(requests[0].phone_code, CODE["code"])
        self.assertEqual(requests[0].phone_code_hash, "hash")
        self.assertEqual(client.disconnect.await_count, 2)

    async def test_owner_precedes_single_bounded_listing_and_exact_group_match(self):
        from telethon.tl.types import InputPeerChannel, InputPeerChat
        gateway = TelethonGateway(12345, "a" * 32, {
            "proxy_type": "socks5", "addr": "127.0.0.1", "port": 7891, "rdns": True})
        client = SimpleNamespace(connect=AsyncMock(), disconnect=AsyncMock(),
                                 get_me=AsyncMock(return_value=SimpleNamespace(id=456, bot=False)))
        calls = []
        async def dialogs(**kwargs):
            calls.append(kwargs)
            for chat_id, peer in [(-9, InputPeerChat(9)), (-8, InputPeerChat(8)),
                                  (fixture.CHAT_IDS[0], InputPeerChannel(124, -899))]:
                yield SimpleNamespace(id=chat_id, is_group=True, entity=peer)
        client.iter_dialogs = dialogs
        wanted = [-8, fixture.CHAT_IDS[0]]
        with patch.object(gateway, "_client", return_value=client):
            with self.assertRaises(PermissionError):
                await gateway.recover_peers("candidate", wanted, lambda uid: uid == 123, lambda: None)
            self.assertFalse(calls)
            client.get_me.return_value.id = 123
            refreshed = await gateway.recover_peers("candidate", wanted, lambda uid: uid == 123, lambda: None)
        self.assertEqual(calls, [{"limit": 500}])
        self.assertEqual(refreshed, {-8: PeerSpec("chat", 8, None),
                                     fixture.CHAT_IDS[0]: PeerSpec("channel", 124, -899)})
        self.assertEqual(client.disconnect.await_count, 2)

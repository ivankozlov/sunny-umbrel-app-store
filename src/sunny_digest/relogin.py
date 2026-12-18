"""Owner-authorized replacement of a lost Telegram session in a locked vault."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import secrets
import stat
from dataclasses import dataclass

from .guardian_engine import TELEGRAM_SETUP_TIMEOUT_S, TELEGRAM_DIALOG_TIMEOUT_S, VPN_RESOLVE_TIMEOUT_S
from .settings import consent_active, load_credentials, load_settings, validate_locked_chats
from .storage import atomic_write_bytes, canonical_json_bytes, read_json
from .vault_storage import RECORD_NAMES


@dataclass(repr=False)
class PendingLogin:
    source: str
    owner: str
    expires: float
    phone: str
    code_hash: str
    session: str
    step: str = "code"


def _owner_pin(paths, source):
    # Provisioned by the operator on the guardian host. Never accept an
    # account ID from the browser or learn it from the candidate session.
    path = paths.private_dir / "telegram-owner.json"
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            return None
        pin = read_json(path, max_bytes=512)
    except (OSError, ValueError):
        return None
    if (set(pin) == {"source_id", "sha256"} and pin["source_id"] == source
            and isinstance(pin["sha256"], str) and re.fullmatch("[0-9a-f]{64}", pin["sha256"])):
        return pin["sha256"]
    return None


def _session_key(text):
    from telethon.sessions import StringSession
    if not isinstance(text, str) or not text or len(text) > 8192 or not text.isascii():
        raise ValueError("invalid candidate session")
    session = StringSession(text)
    if not session.auth_key or session.save() != text:
        raise ValueError("invalid candidate key")
    return session.auth_key.key


def _commit(vault, settings, peers, session, node):
    """The replacement key, its peer hashes and its verified route are indivisible."""
    if set(peers) != {row["chat_id"] for row in settings["chats"]}:
        raise ValueError("incomplete Telegram group set")
    for row in settings["chats"]:
        fresh = peers[row["chat_id"]]
        old = row["peer"]
        if (fresh.kind, fresh.peer_id) != (old["kind"], old["peer_id"]):
            raise ValueError("Telegram group changed")
        old["access_hash"] = fresh.access_hash
    validate_locked_chats(settings["chats"])
    snapshot = vault.snapshot
    if snapshot["source_id"] != settings["source_id"]:
        raise ValueError("vault identity changed")
    records = snapshot["records"]
    del records[RECORD_NAMES["telegram_relogin_pending"]]
    for name, raw in (
        ("telegram_session", session.encode("ascii")),
        ("settings", canonical_json_bytes(settings) + b"\n"),
        ("vpn_active_node", canonical_json_bytes(node) + b"\n"),
    ):
        records[RECORD_NAMES[name]] = base64.b64encode(raw).decode("ascii")
    vault.update(snapshot)


class TelegramRelogin:
    """Only invoked under Guardian's admin lock, after a fresh signed operation."""

    def __init__(self):
        self.clear()

    def clear(self):
        self.pending = None
        self.error = None
        self.done = False
        self.done_until = 0

    def expire(self, now):
        if self.done and now >= self.done_until:
            self.clear()
        if self.pending and now >= self.pending.expires:
            self.clear()
            self.error = "expired"

    def status(self, guardian, view):
        if view.get("phase") != "chat_locked" or not view.get("monitoring_active"):
            return {}
        pin = _owner_pin(guardian.paths, view["source_id"])
        return {
            "relogin_stage": (self.pending.step if self.pending else "done" if self.done
                              else "start" if pin else "unbound"),
            "relogin_check_device": guardian.engine.paths.telegram_relogin_pending.exists(),
            "relogin_error": self.error,
        }

    def validate(self, guardian, payload):
        self.expire(guardian._boottime())
        engine = guardian.engine
        engine._require_no_revocation_warning()
        settings = load_settings(engine.paths)
        if (not settings["chat_locked"] or settings["phase"] != "chat_locked"
                or not engine.paths.watch_state.exists() or not consent_active(settings, engine.clock())):
            raise ValueError("locked active chats required")
        source = settings["source_id"]
        pin = _owner_pin(guardian.paths, source)
        step = payload.get("step")
        if not pin or (self.pending and (source, pin) != (self.pending.source, self.pending.owner)):
            raise ValueError("trusted owner binding required")
        if step == "start" and self.pending is None:
            if (set(payload) == {"step", "phone", "removed", "dialogs"}
                    and payload["removed"] == payload["dialogs"] == "yes"
                    and isinstance(payload["phone"], str) and re.fullmatch(r"\+[0-9]{7,15}", payload["phone"])):
                return settings, pin
        elif self.pending:
            if step == "cancel" and set(payload) == {"step"}:
                return settings, pin
            if (step == self.pending.step and set(payload) == {"step", step}
                    and isinstance(payload[step], str)):
                if step == "code" and re.fullmatch("[0-9]{4,10}", payload[step]):
                    return settings, pin
                if step == "password" and 1 <= len(payload[step].encode()) <= 1024:
                    return settings, pin
        raise ValueError("invalid Telegram recovery step")

    async def execute(self, guardian, payload):
        settings, pin = self.validate(guardian, payload)
        pending = self.pending
        self.clear()  # A signed continuation can only be consumed once.
        if payload["step"] == "cancel":
            return
        engine = guardian.engine
        try:
            # Leave room for revocation/cleanup within the web IPC deadline.
            async with asyncio.timeout(115):
                await self._exchange(guardian, engine, settings, pin, pending, payload)
        except (Exception, asyncio.CancelledError):
            if guardian.vault._snapshot is None or asyncio.current_task().cancelling():
                raise
            self.pending = None
            self.error = self.error or "failed"
        finally:
            try:
                await engine._stop_vpn()
            except BaseException:
                # A candidate route must never be reused by an ordinary tick.
                engine.revoked.set()
                guardian.exit_requested.set()
                raise
        if self.done:
            engine._vpn_repair_state = "succeeded"
            engine._vpn_repair_error_type = None
            engine._vpn_repair_attempted = 1
            engine._telegram_stall_ticks = 0
            engine._vpn_reresolve_after_mono = None
            engine._write_status(last_result="telegram_reauthorized", last_error_type=None)

    async def _exchange(self, guardian, engine, settings, pin, pending, payload):
        epoch = engine._capture_epoch()
        paths = engine.paths
        source = settings["source_id"]
        ids = [row["chat_id"] for row in settings["chats"]]
        self.error = "gate"
        transport = engine.transport_factory(paths, dict(settings["upload"]))
        gate, received = await engine._fresh_gate(transport, source, ids, epoch)
        watch = engine._load_watch_state(source, ids)
        engine._verify_monitor_chain(watch, gate, engine._read_pending(paths.monitor_pending, "monitor"))
        raw = engine._read_pending(paths.pending, "digest")
        engine._verify_digest_chain(gate, ids, engine._load_digest_ack(source, ids),
                                    json.loads(raw) if raw else None)
        if watch["phase"] != "active":
            raise ValueError("monitoring inactive")

        def check():
            engine._require_current_epoch(epoch)
            engine._assert_active_locked(epoch, source, ids, engine._generated_at(gate, received))
            if pending and guardian._boottime() >= pending.expires:
                self.error = "expired"
                raise ValueError("recovery lease expired")

        self.error = "route"
        check()
        node = engine._load_vpn_node()
        hostname = engine._read_node_origin()
        if hostname:
            resolved = await engine._bounded_external(asyncio.to_thread(
                engine.node_resolver, [{**node, "server": hostname}]), VPN_RESOLVE_TIMEOUT_S)
            node = engine._validate_vpn_node({**node, "server": resolved[0]["server"]})
        await engine._start_vpn_node(node)
        credentials = load_credentials(paths)
        gateway = engine._gateway(credentials)
        old = engine._session_text()
        old_key = _session_key(old)

        async def probe(session):
            check()
            return await engine.telegram_probe_function(
                credentials["telegram_api_id"], credentials["telegram_api_hash"], session, epoch)

        marker = paths.telegram_relogin_pending
        if pending is None:
            if await probe(old) is not False:
                self.error = "still_active"
                return
            check()
            engine._mark_session_outstanding()
            self.error = "send"
            # Telegram may authorize immediately (auth.sentCodeSuccess).
            atomic_write_bytes(marker, b"check-device\n")
            session, code_hash = await engine._bounded_external(
                gateway.send_code("", payload["phone"]), TELEGRAM_SETUP_TIMEOUT_S)
            check()
            if _session_key(session) == old_key:
                raise ValueError("existing Telegram key")
            marker.unlink()
            self.pending = PendingLogin(source, pin, guardian._boottime() + 600,
                                        payload["phone"], code_hash, session)
            self.error = None
            return

        check()
        # A crash after sign-in can leave a live device. Persist this before
        # the request, never resume an interrupted attempt or replay a lookup.
        atomic_write_bytes(marker, b"check-device\n")
        session = pending.session
        self.error = pending.step
        try:
            session, needs_password = await engine._bounded_external(
                gateway.authorize_relogin(session, pending.phone, pending.code_hash, check,
                                          **{pending.step: payload[pending.step]}),
                TELEGRAM_SETUP_TIMEOUT_S)
            if needs_password:
                check()
                if pending.step != "code" or _session_key(session) == old_key:
                    raise ValueError("invalid password continuation")
                marker.unlink()
                self.pending = PendingLogin(source, pin, pending.expires, "", "", session, "password")
                self.error = None
                return
            self.error = "probe"
            if _session_key(session) == old_key or await probe(session) is not True:
                raise ValueError("session verification failed")
            check()
            self.error = "groups"

            def matches(user_id):
                if type(user_id) is not int or user_id <= 0:
                    return False
                digest = hashlib.sha256(f"sunny-relogin-v1:{source}:{user_id}".encode()).hexdigest()
                return secrets.compare_digest(pin, digest)

            try:
                peers = await engine._bounded_external(
                    gateway.recover_peers(session, ids, matches, check), TELEGRAM_DIALOG_TIMEOUT_S)
            except PermissionError:
                self.error = "account"
                raise
            check()
            engine._vpn_runtime.ensure_alive()
            if _owner_pin(guardian.paths, source) != pin or load_settings(paths) != settings:
                raise ValueError("recovery policy changed")
            _commit(guardian.vault, settings, peers, session, node)
            self.done, self.error = True, None
            self.done_until = guardian._boottime() + 900
        except BaseException:
            # After an ambiguous replace/fsync the candidate may be canonical.
            if not self.done and guardian.vault._snapshot is not None:
                try:
                    if (_session_key(session) != old_key and await engine._bounded_external(
                            gateway.logout_candidate(session), 20) is True):
                        marker.unlink()
                except Exception:
                    if guardian.vault._snapshot is None:
                        raise
            raise

from __future__ import annotations

import asyncio
import copy
import json
import tempfile
import unittest
import uuid
import base64
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import sunny_digest.guardian_engine as collector_module
from sunny_digest.guardian_engine import (
    Collector,
    DIALOG_CANDIDATES_SCHEMA,
    RECENT_RUNS_LIMIT,
    VPNMigrationRequiredError,
    WATCH_STATE_SCHEMA,
)
from sunny_digest.contracts import (
    build_monitor_upload,
    canonical_digest_bytes,
    canonical_monitor_bytes,
    mention_event_id,
)
from sunny_digest.ipc import SCHEDULER_TICK_S
from sunny_digest.openrouter import FALLBACK_MODEL, DigestText, OpenRouterError
from sunny_digest.models import (
    DialogCandidate,
    DigestChat,
    FetchResult,
    PeerSpec,
    SelectedMessage,
)
from sunny_digest.settings import (
    CONSENT_SCOPE,
    CREDENTIALS_SCHEMA,
    LEGACY_OPUS_48_MODEL,
    OPUS_55_MODEL,
    SETTINGS_SCHEMA,
    load_credentials,
    load_settings,
)
from sunny_digest.contracts import supergroup_link_prefix
from sunny_digest.prompting import (
    DIGEST_SKIP_NOTE_HEAD,
    DIGEST_TRUNCATION_NOTE,
    PROMPT_PREFIX_BYTES,
    message_row_bytes,
    prompt_size,
    render_digest_prompt,
)
from sunny_digest.telegram_gateway import TelethonGateway
from sunny_digest.version import MAX_PROMPT_BYTES
from sunny_digest.storage import (
    Paths,
    atomic_write_bytes,
    atomic_write_json,
    canonical_json_bytes,
    read_json,
)


NOW = datetime(2026, 8, 4, 0, 30, tzinfo=timezone.utc)
SOURCE_ID = "12345678-1234-4678-9234-567812345678"
SELECTION_ID = "22345678-1234-4678-9234-567812345678"
PEERS = [PeerSpec("channel", 124, 91), PeerSpec("channel", 123, 92)]
CHAT_IDS = [peer.telegram_chat_id() for peer in PEERS]
TITLES = ["Первый чат", "Второй чат"]
BASELINE_TOPS = {CHAT_IDS[0]: 10, CHAT_IDS[1]: 20}
BASELINE_HASH = "b" * 64
VPN_NODE = {
    "type": "vless",
    "server": "1.1.1.1",
    "port": 443,
    "uuid": "11111111-2222-4333-8444-555555555555",
    "network": "tcp",
    "tls": True,
    "servername": "cdn.example",
    "client-fingerprint": "chrome",
    "reality-opts": {"public-key": "E" * 43, "short-id": "1a2b3c4d"},
    "flow": "xtls-rprx-vision",
    "udp": False,
}


def known_host_blob():
    key_type = b"ssh-ed25519"
    blob = len(key_type).to_bytes(4, "big") + key_type + (32).to_bytes(
        4, "big") + b"x" * 32
    return base64.b64encode(blob).decode("ascii")


def configure_payload(subscription_url):
    return {
        "telegram_api_id": "12345",
        "telegram_api_hash": "a" * 32,
        "vpn_subscription_url": subscription_url,
        "openrouter_api_key": "sk-or-test-secret",
        "openrouter_model": "anthropic/example",
        "upload_host": "receiver.example",
        "upload_port": "22",
        "upload_user": "root",
        "known_host": f"receiver.example ssh-ed25519 {known_host_blob()}",
        "consent_expires_at": "2026-08-05T00:00:00Z",
    }


def make_paths(root: Path) -> Paths:
    return Paths(root / "config", root / "private", root / "runtime",
                 root / "runtime" / "control.sock")


def locked_chats():
    return [
        {"chat_id": chat_id, "title": title, "peer": peer.as_dict(),
         "initial_message_id": 0}
        for chat_id, title, peer in zip(CHAT_IDS, TITLES, PEERS)
    ]


def initial_watch_state(phase="activation_requested"):
    if phase == "activation_requested":
        sequence, digest_hash = 0, None
        monitor = {chat_id: 0 for chat_id in CHAT_IDS}
        local = {chat_id: 0 for chat_id in CHAT_IDS}
    else:
        sequence, digest_hash = 1, BASELINE_HASH
        monitor = dict(BASELINE_TOPS)
        local = dict(BASELINE_TOPS)
    return {
        "schema": WATCH_STATE_SCHEMA,
        "source_id": SOURCE_ID,
        "phase": phase,
        "monitor_sequence": sequence,
        "monitor_content_sha256": digest_hash,
        "monitor_cursors": [
            {"chat_id": chat_id, "through_message_id": monitor[chat_id]}
            for chat_id in CHAT_IDS
        ],
        "chats": [
            {"chat_id": chat_id,
             "scan_through_message_id": local[chat_id],
             "read_pending_through_message_id": local[chat_id],
             "read_acked_through_message_id": local[chat_id]}
            for chat_id in CHAT_IDS
        ],
    }


def seed_locked(paths: Paths, *, watch_phase: str | None = None):
    paths.ensure()
    atomic_write_json(paths.settings, {
        "schema": SETTINGS_SCHEMA,
        "phase": "chat_locked",
        "chat_locked": True,
        "openrouter_model": "anthropic/example",
        "upload": {"host": "receiver.example", "port": 22, "user": "root"},
        "consent": {
            "scope": CONSENT_SCOPE,
            "granted_at": "2026-08-04T00:00:00Z",
            "expires_at": "2026-08-05T00:00:00Z",
        },
        "source_id": SOURCE_ID,
        "chats": locked_chats(),
        "upload_public_key": "ssh-ed25519 AAAAtest source",
        "upload_key_fingerprint": "SHA256:test",
    })
    atomic_write_json(paths.credentials, {
        "schema": CREDENTIALS_SCHEMA,
        "telegram_api_id": 12345,
        "telegram_api_hash": "a" * 32,
        "openrouter_api_key": "sk-or-test-secret",
    })
    atomic_write_json(paths.vpn_active_node, VPN_NODE)
    atomic_write_bytes(paths.telegram_session, b"string-session", 0o600)
    atomic_write_json(paths.telegram_session_outstanding, {
        "schema": "sunny.personal-chats.session-outstanding.v2",
        "outstanding": True,
        "created_at": "2026-08-04T00:00:00Z",
    })
    atomic_write_bytes(paths.chat_locked, b"locked\n", 0o600)
    if watch_phase is not None:
        atomic_write_json(paths.watch_state, initial_watch_state(watch_phase))


def gate(*, baseline_required=False, monitor_sequence=2,
         monitor_previous=BASELINE_HASH, monitor_cursors=None,
         digest_due=False, digest_sequence=1, digest_previous=None,
         digest_cursors=None, server_time="2026-08-04T00:30:00Z",
         digest_date="2026-08-04",
         prepare_not_before="2026-08-04T03:00:00+03:00",
         accept_until="2026-08-04T04:45:00+03:00"):
    monitor_cursors = monitor_cursors or (
        {chat_id: 0 for chat_id in CHAT_IDS}
        if baseline_required else dict(BASELINE_TOPS)
    )
    digest_cursors = digest_cursors or {chat_id: 0 for chat_id in CHAT_IDS}
    return {
        "schema": "sunny.personal-chats.status-gate.v2",
        "ok": True,
        "server_time": server_time,
        "timezone": "Europe/Istanbul",
        "monitor": {
            "baseline_required": baseline_required,
            "next_sequence": 1 if baseline_required else monitor_sequence,
            "previous_sha256": None if baseline_required else monitor_previous,
            "cursors": [
                {"chat_id": chat_id,
                 "through_message_id": monitor_cursors[chat_id]}
                for chat_id in monitor_cursors
            ],
            "max_upload_bytes": 32768,
        },
        "digest": {
            "due": digest_due,
            "reason": "due" if digest_due else "before_window",
            "digest_date": digest_date,
            "prepare_not_before": prepare_not_before,
            "accept_until": accept_until,
            "next_sequence": digest_sequence,
            "previous_sha256": digest_previous,
            "cursors": [
                {"chat_id": chat_id,
                 "through_message_id": digest_cursors[chat_id]}
                for chat_id in digest_cursors
            ],
            "max_upload_bytes": 32768,
        },
    }


class FakeTransport:
    def __init__(self, paths: Paths, gate_value, trace=None):
        self.paths = paths
        self.value = copy.deepcopy(gate_value)
        self.trace = trace if trace is not None else []
        self.gate_calls = 0
        self.monitor_uploads = []
        self.digest_uploads = []
        self.lose_monitor_ack = False
        self.lose_digest_ack = False
        # Набор чатов расширяем: после расширения приложение законно шлёт
        # больше идентификаторов, чем было при установке.
        self.expected_chat_ids = list(CHAT_IDS)

    async def gate(self, source_id, chat_ids, revoked):
        self.trace.append("status")
        self.gate_calls += 1
        if (source_id != SOURCE_ID or chat_ids != self.expected_chat_ids
                or revoked.is_set()):
            raise AssertionError("invalid status binding")
        return copy.deepcopy(self.value)

    async def upload_monitor(self, raw, revoked):
        self.trace.append("monitor_upload")
        self.assert_pending_monitor_before_upload()
        payload = json.loads(raw)
        self.monitor_uploads.append(payload)
        cursors = {row["chat_id"]: row["through_message_id"]
                   for row in self.value["monitor"]["cursors"]}
        for row in payload["ranges"]:
            cursors[row["chat_id"]] = row["through_message_id"]
        self.value["monitor"].update({
            "baseline_required": False,
            "next_sequence": payload["sequence"] + 1,
            "previous_sha256": payload["content_sha256"],
            # Порядок и состав — из ожидаемого набора: после расширения
            # приёмник объявляет и новый чат, и gate без него не прошёл бы
            # сверку с локальным набором.
            "cursors": [
                {"chat_id": chat_id, "through_message_id": cursors[chat_id]}
                for chat_id in self.expected_chat_ids
            ],
        })
        if self.lose_monitor_ack:
            self.lose_monitor_ack = False
            raise RuntimeError("lost monitor ACK")
        return {"ok": True}

    def assert_pending_monitor_before_upload(self):
        if not self.paths.monitor_pending.exists():
            raise AssertionError("monitor bytes were not fsynced before upload")

    async def upload_digest(self, raw, revoked):
        self.trace.append("digest_upload")
        if not self.paths.pending.exists():
            raise AssertionError("digest bytes were not fsynced before upload")
        payload = json.loads(raw)
        self.digest_uploads.append(payload)
        self.value["digest"].update({
            "due": False,
            "next_sequence": payload["sequence"] + 1,
            "previous_sha256": payload["content_sha256"],
            "cursors": [
                {"chat_id": row["chat_id"],
                 "through_message_id": row["through_message_id"]}
                for row in payload["chat_ranges"]
            ],
        })
        if self.lose_digest_ack:
            self.lose_digest_ack = False
            raise RuntimeError("lost digest ACK")
        return {"ok": True}


class FakeGateway:
    def __init__(self, paths: Paths, trace=None):
        self.paths = paths
        self.trace = trace if trace is not None else []
        self.tops = dict(BASELINE_TOPS)
        self.top_failures = []
        self.read_failures = []
        self.snapshot_calls = 0
        self.peer_tops_calls = 0
        self.read_batches = []
        self.topic_batches = []
        self.topic_failures = []
        self.boundary_calls = []
        self.boundary = {chat_id: 0 for chat_id in CHAT_IDS}
        self.fetch_calls = []
        self.fetches = {
            chat_id: FetchResult(1, [SelectedMessage(1, 7, NOW, f"text-{chat_id}")])
            for chat_id in CHAT_IDS
        }
        self.dialogs = [
            DialogCandidate(chat_id, title, peer)
            for chat_id, title, peer in zip(CHAT_IDS, TITLES, PEERS)
        ]
        self.resolve_calls = []
        self.expected_chat_ids = list(CHAT_IDS)
        self.send_code_calls = 0
        self.logout_calls = 0

    async def send_code(self, _session, _phone):
        self.send_code_calls += 1
        return "new-session", "phone-code-hash"

    async def resolve_message_links(self, _session, links):
        self.resolve_calls.append(list(links))
        return self.dialogs

    async def snapshot_tops(self, _session, selected):
        self.trace.append("snapshot")
        self.snapshot_calls += 1
        self.assert_exact_selected(selected)
        return dict(self.tops)

    def assert_exact_selected(self, selected):
        # Сторож ловит выход ЗА набор. Подмножество законно: extension
        # baseline снимает срез только по добавленным чатам, а не по всем.
        chosen = [row[0] for row in selected]
        if (not set(chosen) <= set(self.expected_chat_ids)
                or chosen != sorted(chosen, key=self.expected_chat_ids.index)
                or len(set(chosen)) != len(chosen)):
            raise AssertionError("collector escaped locked chat set")

    async def snapshot_peer_tops(self, _session, selected):
        self.trace.append("tops")
        self.peer_tops_calls += 1
        self.assert_exact_selected(selected)
        tops = {
            row[0]: self.tops[row[0]] for row in selected
            if row[0] not in self.top_failures
        }
        return tops, [row[0] for row in selected if row[0] in self.top_failures]

    async def acknowledge_reads(self, _session, targets, *, topics_only=()):
        self.trace.append("read_batch")
        peers = [row for row in targets if row[0] not in topics_only]
        if peers:
            self.read_batches.append(peers)
        self.topic_batches.append([(row[0], row[2]) for row in targets])
        succeeded = [row[0] for row in targets if row[0] not in self.read_failures]
        return succeeded, list(self.read_failures), list(self.topic_failures)

    async def boundary_cursor(self, _session, peer, not_before):
        chat_id = peer.telegram_chat_id()
        self.boundary_calls.append((chat_id, not_before))
        return self.boundary[chat_id]

    async def fetch(self, _session, peer, chat_id, start, cutoff,
                    not_before_at=None, max_prompt_bytes=None, chat_title=None,
                    prefix_messages=(), defer_oversized_first=False):
        if peer.telegram_chat_id() != chat_id:
            raise AssertionError("wrong daily peer")
        self.fetch_calls.append({
            "chat_id": chat_id, "start": start, "cutoff": cutoff,
            "not_before": not_before_at, "budget": max_prompt_bytes,
            "title": chat_title, "prefix": list(prefix_messages),
            "defer_oversized_first": defer_oversized_first,
        })
        result = self.fetches[chat_id]
        if isinstance(result, list):
            result = result.pop(0)
        if isinstance(result, BaseException):
            raise result
        return result

    async def logout(self, _session):
        self.logout_calls += 1
        return True


class FakeVPNRuntime:
    def __init__(self, _private_dir, trace=None):
        self.ready = False
        self.trace = trace if trace is not None else []
        self.starts = []
        self.stop_calls = 0
        self.start_error = None
        self.stop_error = None

    async def start(self, node):
        self.trace.append("vpn_start")
        self.starts.append(copy.deepcopy(node))
        if self.start_error is not None:
            raise self.start_error
        self.ready = True

    def ensure_alive(self):
        if not self.ready:
            raise RuntimeError("VPN is not ready")

    async def stop(self):
        self.trace.append("vpn_stop")
        self.stop_calls += 1
        self.ready = False
        if self.stop_error is not None:
            raise self.stop_error


class BlockingVPNRuntime(FakeVPNRuntime):
    def __init__(self, private_dir):
        super().__init__(private_dir)
        self.start_entered = asyncio.Event()
        self.allow_start = asyncio.Event()

    async def start(self, node):
        self.trace.append("vpn_start")
        self.starts.append(copy.deepcopy(node))
        self.start_entered.set()
        await self.allow_start.wait()
        self.ready = True


def legacy_mentions_payload(gate_value, chat_index: int, message_id: int):
    """Событие упоминания в том виде, в каком его стейджил 0.2.12.

    Нужен только проверкам досылки: сам collector такие события больше не
    формирует (решение 13.09.2026), но pending-файл от прежней версии
    может пережить обновление."""
    chat_id = CHAT_IDS[chat_index]
    cursor = next(row["through_message_id"] for row in gate_value["monitor"]["cursors"]
                  if row["chat_id"] == chat_id)
    return build_monitor_upload(
        source_id=SOURCE_ID, gate=gate_value, kind="mentions",
        ranges=[{"chat_id": chat_id, "from_message_id_exclusive": cursor,
                 "through_message_id": message_id}],
        events=[{
            "event_id": mention_event_id(SOURCE_ID, chat_id, message_id),
            "message_id": message_id,
            "date": "2026-08-04T00:29:00Z",
            "chat_title": TITLES[chat_index],
            "sender": "Иван",
            "snippet": "@ivan проверь",
            "link": f"https://t.me/c/{PEERS[chat_index].peer_id}/{message_id}",
        }],
        generated_at=NOW,
    )


class FakeTunnel:
    """Фейк ssh-туннеля: тесты не поднимают настоящий ssh.

    Считает start/stop, чтобы регресс мог проверить, что канал закрывается
    даже при провале запроса."""

    instances = []

    def __init__(self, paths, upload):
        self.paths = paths
        self.upload = upload
        self.started = 0
        self.stopped = 0
        self.alive = True
        FakeTunnel.instances.append(self)

    async def start(self):
        self.started += 1

    def ensure_alive(self):
        if not self.alive:
            from sunny_digest.openrouter_tunnel import TunnelUnavailableError
            raise TunnelUnavailableError("tunnel died")

    async def stop(self):
        self.stopped += 1


def collector_for(paths, gateway, transport, digest_calls=None, runtime=None):
    digest_calls = digest_calls if digest_calls is not None else []

    async def digest(chats, model, key, revoked, *_rest):
        digest_calls.append((chats, model, key, revoked.is_set()))
        return "Общий дайджест"

    async def fake_openrouter_keygen(paths_, source_id):
        # реальный ssh-keygen в 27 прогонах не нужен и делает тесты медленными
        paths_.openrouter_key.write_text("private", encoding="ascii")
        paths_.openrouter_public_key.write_text(
            f"ssh-ed25519 AAAAtest {source_id}@sunny-openrouter", encoding="ascii")
        return "ssh-ed25519 AAAAtest", "SHA256:test"

    runtime = runtime or FakeVPNRuntime(paths.private_dir)
    return Collector(
        paths,
        gateway_factory=lambda *_: gateway,
        digest_function=digest,
        transport_factory=lambda *_: transport,
        tunnel_factory=FakeTunnel,
        openrouter_keygen_function=fake_openrouter_keygen,
        vpn_runtime_factory=lambda _private: runtime,
        clock=lambda: NOW,
    )


def seed_vpn_repair_protected_files(paths: Paths):
    atomic_write_bytes(paths.known_hosts, b"receiver.example ssh-ed25519 test\n")
    atomic_write_bytes(paths.upload_key, b"private-upload-key")
    atomic_write_bytes(paths.upload_public_key, b"public-upload-key\n")
    atomic_write_bytes(paths.pending, b'{"pending":"digest"}\n')
    atomic_write_bytes(paths.monitor_pending, b'{"pending":"monitor"}\n')
    atomic_write_bytes(paths.acknowledged, b'{"acknowledged":true}\n')


def vpn_repair_protected_snapshot(paths: Paths):
    return {
        path: path.read_bytes()
        for path in (
            paths.settings,
            paths.credentials,
            paths.telegram_session,
            paths.telegram_session_outstanding,
            paths.chat_locked,
            paths.watch_state,
            paths.known_hosts,
            paths.upload_key,
            paths.upload_public_key,
            paths.pending,
            paths.monitor_pending,
            paths.acknowledged,
        )
    }


class TestBugLiveVPNRepair20260814(unittest.IsolatedAsyncioTestCase):
    """A locally-ready VLESS node reset Telegram before any locked peer access."""

    async def test_live_vpn_repair_commits_only_authorized_candidate_without_state_loss(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = make_paths(root)
            seed_locked(paths, watch_phase="active")
            seed_vpn_repair_protected_files(paths)
            before = vpn_repair_protected_snapshot(paths)
            bad = copy.deepcopy(VPN_NODE)
            bad["server"] = "2.2.2.2"
            good = copy.deepcopy(VPN_NODE)
            good["server"] = "3.3.3.3"
            secret_url = "https://subscription.example/client?token=repair-secret"
            fetched = []

            async def fetch(source):
                fetched.append(source)
                return [copy.deepcopy(VPN_NODE), bad, good]

            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True
            probe_calls = []
            probe_results = [TimeoutError(), True]

            async def probe(api_id, api_hash, session, revoked):
                probe_calls.append((api_id, api_hash, session, revoked.is_set()))
                result = probe_results.pop(0)
                if isinstance(result, BaseException):
                    raise result
                return result

            collector = Collector(
                paths,
                vpn_runtime_factory=lambda _private: runtime,
                subscription_fetcher=fetch,
                telegram_probe_function=probe,
                clock=lambda: NOW,
            )

            queued = await collector.replace_vpn(secret_url)
            self.assertEqual(queued["last_result"], "vpn_repairing")
            task = collector._vpn_repair_task
            self.assertIsNotNone(task)
            await task

            self.assertEqual(fetched, [secret_url])
            self.assertEqual(runtime.starts, [bad, good])
            self.assertEqual(probe_calls, [
                (12345, "a" * 32, "string-session", False),
                (12345, "a" * 32, "string-session", False),
            ])
            self.assertEqual(read_json(paths.vpn_active_node), good)
            for path, raw in before.items():
                self.assertEqual(path.read_bytes(), raw, path)
            persisted = b"".join(
                path.read_bytes() for path in root.rglob("*") if path.is_file()
            )
            self.assertNotIn(secret_url.encode(), persisted)
            status = await collector.public_status()
            self.assertEqual(status["last_result"], "vpn_repaired")
            self.assertIsNone(status["last_error_type"])
            self.assertFalse(status["vpn_repairing"])

    async def test_failed_live_vpn_repair_restores_old_runtime_and_exact_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            seed_vpn_repair_protected_files(paths)
            old_node_bytes = paths.vpn_active_node.read_bytes()
            protected = vpn_repair_protected_snapshot(paths)
            secret_url = (
                "https://subscription.example/client?token=failed-repair-secret")
            first = copy.deepcopy(VPN_NODE)
            first["server"] = "2.2.2.2"
            second = copy.deepcopy(VPN_NODE)
            second["server"] = "3.3.3.3"

            async def fetch(_source):
                return [first, second]

            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True
            probe_results = [TimeoutError(), ConnectionError()]

            async def probe(_api_id, _api_hash, _session, _revoked):
                result = probe_results.pop(0)
                if isinstance(result, BaseException):
                    raise result
                return result

            collector = Collector(
                paths,
                vpn_runtime_factory=lambda _private: runtime,
                subscription_fetcher=fetch,
                telegram_probe_function=probe,
                clock=lambda: NOW,
            )

            await collector.replace_vpn(secret_url)
            task = collector._vpn_repair_task
            self.assertIsNotNone(task)
            await task

            self.assertEqual(runtime.starts, [first, second, VPN_NODE])
            self.assertEqual(paths.vpn_active_node.read_bytes(), old_node_bytes)
            for path, raw in protected.items():
                self.assertEqual(path.read_bytes(), raw, path)
            status = await collector.public_status()
            self.assertEqual(status["last_result"], "vpn_repair_failed")
            self.assertEqual(status["last_error_type"], "VPNRepairFailed")
            self.assertFalse(status["vpn_repairing"])
            persisted = b"".join(
                path.read_bytes()
                for path in Path(temporary).rglob("*") if path.is_file()
            )
            self.assertNotIn(secret_url.encode(), persisted)

    async def test_repair_waits_for_active_run_before_stopping_runtime(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            candidate = copy.deepcopy(VPN_NODE)
            candidate["server"] = "2.2.2.2"

            async def fetch(_source):
                return [candidate]

            async def probe(*_args):
                return True

            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True
            collector = Collector(
                paths,
                vpn_runtime_factory=lambda _private: runtime,
                subscription_fetcher=fetch,
                telegram_probe_function=probe,
                clock=lambda: NOW,
            )
            await collector.run_lock.acquire()
            try:
                await collector.replace_vpn(
                    "https://subscription.example/locked-run")
                task = collector._vpn_repair_task
                self.assertIsNotNone(task)
                for _ in range(10):
                    await asyncio.sleep(0)
                    if collector._vpn_repair_state == "waiting_for_run":
                        break
                self.assertEqual(collector._vpn_repair_state, "waiting_for_run")
                self.assertEqual(runtime.stop_calls, 0)
                self.assertEqual(runtime.starts, [])
            finally:
                collector.run_lock.release()
            await task
            self.assertEqual(runtime.starts, [candidate])

    async def test_duplicate_repair_is_rejected_without_replacing_first_url(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            fetch_entered = asyncio.Event()
            allow_fetch = asyncio.Event()
            fetched = []

            async def fetch(source):
                fetched.append(source)
                fetch_entered.set()
                await allow_fetch.wait()
                return [VPN_NODE]

            collector = Collector(
                paths,
                vpn_runtime_factory=lambda private: FakeVPNRuntime(private),
                subscription_fetcher=fetch,
                clock=lambda: NOW,
            )
            first = "https://subscription.example/first?token=first-secret"
            second = "https://subscription.example/second?token=second-secret"
            await collector.replace_vpn(first)
            task = collector._vpn_repair_task
            await fetch_entered.wait()
            with self.assertRaises(RuntimeError):
                await collector.replace_vpn(second)
            self.assertEqual(fetched, [first])
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            persisted = b"".join(
                path.read_bytes()
                for path in Path(temporary).rglob("*") if path.is_file()
            )
            self.assertNotIn(first.encode(), persisted)
            self.assertNotIn(second.encode(), persisted)

    async def test_reset_during_probe_stops_candidate_without_restarting_old(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            candidate = copy.deepcopy(VPN_NODE)
            candidate["server"] = "2.2.2.2"
            probe_entered = asyncio.Event()

            async def fetch(_source):
                return [candidate]

            async def probe(*_args):
                probe_entered.set()
                await asyncio.Event().wait()

            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True
            collector = Collector(
                paths,
                vpn_runtime_factory=lambda _private: runtime,
                subscription_fetcher=fetch,
                telegram_probe_function=probe,
                clock=lambda: NOW,
            )
            await collector.replace_vpn(
                "https://subscription.example/reset?token=reset-secret")
            repair = collector._vpn_repair_task
            await probe_entered.wait()
            # Remove the session only to isolate the repair cleanup from the
            # reset logout path, which legitimately restarts the persisted old node.
            paths.telegram_session.unlink()
            paths.telegram_session_outstanding.unlink()
            await collector.revoke_and_reset()
            await asyncio.gather(repair, return_exceptions=True)
            self.assertEqual(runtime.starts, [candidate])
            self.assertFalse(runtime.ready)
            for path in paths.reset_files():
                self.assertFalse(path.exists(), path)

    async def test_reset_during_probe_lets_only_logout_path_restart_old_node(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            candidate = copy.deepcopy(VPN_NODE)
            candidate["server"] = "2.2.2.2"
            probe_entered = asyncio.Event()

            async def fetch(_source):
                return [candidate]

            async def probe(*_args):
                probe_entered.set()
                await asyncio.Event().wait()

            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True
            gateway = FakeGateway(paths)
            collector = Collector(
                paths,
                gateway_factory=lambda *_args: gateway,
                vpn_runtime_factory=lambda _private: runtime,
                subscription_fetcher=fetch,
                telegram_probe_function=probe,
                clock=lambda: NOW,
            )
            await collector.replace_vpn(
                "https://subscription.example/reset-with-logout")
            repair = collector._vpn_repair_task
            await probe_entered.wait()
            result = await collector.revoke_and_reset()
            await asyncio.gather(repair, return_exceptions=True)
            self.assertEqual(runtime.starts, [candidate, VPN_NODE])
            self.assertEqual(gateway.logout_calls, 1)
            self.assertFalse(runtime.ready)
            self.assertFalse(result["revocation_required"])
            for path in paths.reset_files():
                self.assertFalse(path.exists(), path)

    async def test_close_during_probe_does_not_restart_old_runtime(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            candidate = copy.deepcopy(VPN_NODE)
            candidate["server"] = "2.2.2.2"
            probe_entered = asyncio.Event()

            async def fetch(_source):
                return [candidate]

            async def probe(*_args):
                probe_entered.set()
                await asyncio.Event().wait()

            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True
            collector = Collector(
                paths,
                vpn_runtime_factory=lambda _private: runtime,
                subscription_fetcher=fetch,
                telegram_probe_function=probe,
                clock=lambda: NOW,
            )
            await collector.replace_vpn(
                "https://subscription.example/close-during-probe")
            repair = collector._vpn_repair_task
            await probe_entered.wait()
            await collector.close()
            await asyncio.gather(repair, return_exceptions=True)
            self.assertEqual(runtime.starts, [candidate])
            self.assertFalse(runtime.ready)

    async def test_partial_candidate_commit_failure_restores_exact_old_node(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            old_bytes = paths.vpn_active_node.read_bytes()
            candidate = copy.deepcopy(VPN_NODE)
            candidate["server"] = "2.2.2.2"

            async def fetch(_source):
                return [candidate]

            async def probe(*_args):
                return True

            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True
            collector = Collector(
                paths,
                vpn_runtime_factory=lambda _private: runtime,
                subscription_fetcher=fetch,
                telegram_probe_function=probe,
                clock=lambda: NOW,
            )
            real_write = collector_module.atomic_write_json
            failed = False

            def fail_after_replace(path, value, mode=0o600):
                nonlocal failed
                real_write(path, value, mode)
                if path == paths.vpn_active_node and value == candidate and not failed:
                    failed = True
                    raise OSError("simulated directory fsync failure")

            with patch.object(
                collector_module, "atomic_write_json", side_effect=fail_after_replace,
            ):
                await collector.replace_vpn(
                    "https://subscription.example/write-failure")
                task = collector._vpn_repair_task
                await task
            self.assertEqual(paths.vpn_active_node.read_bytes(), old_bytes)
            self.assertEqual(runtime.starts, [candidate, VPN_NODE])
            status = await collector.public_status()
            self.assertEqual(status["last_error_type"], "VPNRepairFailed")

    async def test_rollback_start_failure_keeps_old_canonical_and_reports_unready(self):
        class RollbackFailRuntime(FakeVPNRuntime):
            async def start(self, node):
                self.trace.append("vpn_start")
                self.starts.append(copy.deepcopy(node))
                if node == VPN_NODE:
                    self.ready = False
                    raise RuntimeError("old route cannot start")
                self.ready = True

        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            old_bytes = paths.vpn_active_node.read_bytes()
            candidate = copy.deepcopy(VPN_NODE)
            candidate["server"] = "2.2.2.2"

            async def fetch(_source):
                return [candidate]

            async def probe(*_args):
                raise TimeoutError

            runtime = RollbackFailRuntime(paths.private_dir)
            runtime.ready = True
            collector = Collector(
                paths,
                vpn_runtime_factory=lambda _private: runtime,
                subscription_fetcher=fetch,
                telegram_probe_function=probe,
                clock=lambda: NOW,
            )
            await collector.replace_vpn(
                "https://subscription.example/rollback-failure")
            task = collector._vpn_repair_task
            await task
            self.assertEqual(paths.vpn_active_node.read_bytes(), old_bytes)
            self.assertFalse(runtime.ready)
            status = await collector.public_status()
            self.assertEqual(status["last_error_type"], "VPNRollbackError")
            self.assertFalse(status["vpn_ready"])

    async def test_unauthorized_session_stops_candidate_search(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            candidates = []
            for server in ("2.2.2.2", "3.3.3.3"):
                node = copy.deepcopy(VPN_NODE)
                node["server"] = server
                candidates.append(node)

            async def fetch(_source):
                return candidates

            async def probe(*_args):
                return False

            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True
            collector = Collector(
                paths,
                vpn_runtime_factory=lambda _private: runtime,
                subscription_fetcher=fetch,
                telegram_probe_function=probe,
                clock=lambda: NOW,
            )
            await collector.replace_vpn(
                "https://subscription.example/unauthorized")
            task = collector._vpn_repair_task
            await task
            self.assertEqual(runtime.starts, [candidates[0], VPN_NODE])
            status = await collector.public_status()
            self.assertEqual(
                status["last_error_type"], "TelegramSessionUnauthorized")

    async def test_candidate_that_dies_after_authorization_is_not_committed(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            candidates = []
            for server in ("2.2.2.2", "3.3.3.3"):
                node = copy.deepcopy(VPN_NODE)
                node["server"] = server
                candidates.append(node)

            async def fetch(_source):
                return candidates

            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True
            probe_calls = 0

            async def probe(*_args):
                nonlocal probe_calls
                probe_calls += 1
                if probe_calls == 1:
                    runtime.ready = False
                return True

            collector = Collector(
                paths,
                vpn_runtime_factory=lambda _private: runtime,
                subscription_fetcher=fetch,
                telegram_probe_function=probe,
                clock=lambda: NOW,
            )
            await collector.replace_vpn(
                "https://subscription.example/died-after-auth")
            task = collector._vpn_repair_task
            await task
            self.assertEqual(runtime.starts, candidates)
            self.assertEqual(read_json(paths.vpn_active_node), candidates[1])

    async def test_total_timeout_before_run_lock_never_touches_runtime(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            candidate = copy.deepcopy(VPN_NODE)
            candidate["server"] = "2.2.2.2"

            async def fetch(_source):
                return [candidate]

            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True
            collector = Collector(
                paths,
                vpn_runtime_factory=lambda _private: runtime,
                subscription_fetcher=fetch,
                clock=lambda: NOW,
            )
            await collector.run_lock.acquire()
            try:
                with patch.object(
                    collector_module, "VPN_REPAIR_RUN_LOCK_TIMEOUT_S", 0.01,
                ):
                    await collector.replace_vpn(
                        "https://subscription.example/run-timeout")
                    task = collector._vpn_repair_task
                    await task
            finally:
                collector.run_lock.release()
            self.assertEqual(runtime.stop_calls, 0)
            self.assertEqual(runtime.starts, [])
            status = await collector.public_status()
            self.assertEqual(status["last_error_type"], "VPNRepairTimeout")

    async def test_stop_side_effect_failure_still_restarts_old_runtime(self):
        class StopOnceRuntime(FakeVPNRuntime):
            async def stop(self):
                self.trace.append("vpn_stop")
                self.stop_calls += 1
                self.ready = False
                if self.stop_calls == 1:
                    raise RuntimeError("late runtime cleanup failure")

        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            old_bytes = paths.vpn_active_node.read_bytes()
            candidate = copy.deepcopy(VPN_NODE)
            candidate["server"] = "2.2.2.2"

            async def fetch(_source):
                return [candidate]

            runtime = StopOnceRuntime(paths.private_dir)
            runtime.ready = True
            collector = Collector(
                paths,
                vpn_runtime_factory=lambda _private: runtime,
                subscription_fetcher=fetch,
                clock=lambda: NOW,
            )
            await collector.replace_vpn(
                "https://subscription.example/late-stop-failure")
            task = collector._vpn_repair_task
            await task
            self.assertEqual(runtime.starts, [VPN_NODE])
            self.assertTrue(runtime.ready)
            self.assertEqual(paths.vpn_active_node.read_bytes(), old_bytes)
            status = await collector.public_status()
            self.assertEqual(status["last_error_type"], "VPNRepairFailed")

    async def test_run_lock_wait_does_not_consume_candidate_testing_budget(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            candidate = copy.deepcopy(VPN_NODE)
            candidate["server"] = "2.2.2.2"

            async def fetch(_source):
                return [candidate]

            async def probe(*_args):
                return True

            # Verify the two deadline boundaries directly: wall-clock sleeps
            # made this release gate depend on GitHub runner load.
            wait_timeouts = []

            async def wait_for(awaitable, *, timeout):
                wait_timeouts.append(timeout)
                return await awaitable

            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True
            collector = Collector(
                paths,
                vpn_runtime_factory=lambda _private: runtime,
                subscription_fetcher=fetch,
                telegram_probe_function=probe,
                clock=lambda: NOW,
            )
            await collector.run_lock.acquire()
            lock_held = True
            try:
                with (
                    patch.object(collector_module.asyncio, "wait_for", wait_for),
                    patch.object(
                        collector_module, "VPN_REPAIR_RUN_LOCK_TIMEOUT_S", 1.0),
                    patch.object(
                        collector_module, "VPN_REPAIR_TEST_TIMEOUT_S", 2.0),
                ):
                    await collector.replace_vpn(
                        "https://subscription.example/separate-budgets")
                    task = collector._vpn_repair_task
                    for _ in range(10):
                        await asyncio.sleep(0)
                        if len(wait_timeouts) >= 2:
                            break
                    self.assertEqual(wait_timeouts, [
                        collector_module.VPN_SUBSCRIPTION_TIMEOUT_S, 1.0,
                    ])
                    collector.run_lock.release()
                    lock_held = False
                    await task
            finally:
                if lock_held:
                    collector.run_lock.release()
            self.assertEqual(wait_timeouts, [
                collector_module.VPN_SUBSCRIPTION_TIMEOUT_S, 1.0, 2.0,
            ])
            self.assertEqual(read_json(paths.vpn_active_node), candidate)
            status = await collector.public_status()
            self.assertEqual(status["last_result"], "vpn_repaired")

    async def test_repair_requires_locked_nonrevoked_session(self):
        for case in ("missing_lock", "missing_session", "revocation_warning"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temporary:
                paths = make_paths(Path(temporary))
                seed_locked(paths, watch_phase="active")
                if case == "missing_lock":
                    paths.chat_locked.unlink()
                elif case == "missing_session":
                    paths.telegram_session.unlink()
                else:
                    atomic_write_json(paths.revocation_warning, {
                        "schema": "sunny.personal-chats.revocation-warning.v2",
                        "warning": "TelegramLogoutUnconfirmed",
                        "created_at": "2026-08-04T00:00:00Z",
                    })
                collector = Collector(
                    paths,
                    vpn_runtime_factory=lambda private: FakeVPNRuntime(private),
                    subscription_fetcher=lambda _source: None,
                    clock=lambda: NOW,
                )
                with self.assertRaises((RuntimeError, ValueError)):
                    await collector.replace_vpn(
                        "https://subscription.example/precondition-secret")
                self.assertIsNone(collector._vpn_repair_task)

    async def test_init_migrates_valid_legacy_model_but_keeps_invalid_lock_recoverable(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            settings = read_json(paths.settings)
            settings["openrouter_model"] = LEGACY_OPUS_48_MODEL
            atomic_write_json(paths.settings, settings)

            Collector(
                paths,
                vpn_runtime_factory=lambda private: FakeVPNRuntime(private),
                clock=lambda: NOW,
            )

            self.assertEqual(read_json(paths.settings)["openrouter_model"], OPUS_55_MODEL)
            paths.chat_locked.unlink()
            settings = read_json(paths.settings)
            settings["openrouter_model"] = LEGACY_OPUS_48_MODEL
            atomic_write_json(paths.settings, settings)
            recovered = Collector(
                paths,
                vpn_runtime_factory=lambda private: FakeVPNRuntime(private),
                clock=lambda: NOW,
            )
            status = await recovered.public_status()
            self.assertEqual(status["phase"], "error")
            self.assertEqual(
                read_json(paths.settings)["openrouter_model"], LEGACY_OPUS_48_MODEL)

    async def test_repair_tests_at_most_eight_deduplicated_candidates(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            candidates = []
            for index in range(2, 12):
                node = copy.deepcopy(VPN_NODE)
                node["server"] = f"20.{index}.1.1"
                candidates.append(node)

            async def fetch(_source):
                return [candidates[0], candidates[0], *candidates]

            async def probe(*_args):
                raise TimeoutError

            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True
            collector = Collector(
                paths,
                vpn_runtime_factory=lambda _private: runtime,
                subscription_fetcher=fetch,
                telegram_probe_function=probe,
                clock=lambda: NOW,
            )
            await collector.replace_vpn(
                "https://subscription.example/bounded-candidates")
            task = collector._vpn_repair_task
            await task
            self.assertEqual(runtime.starts[:-1], candidates[:8])
            self.assertEqual(runtime.starts[-1], VPN_NODE)
            status = await collector.public_status()
            self.assertEqual(status["vpn_repair_attempted"], 8)


class TestBugVPNRepairStatusFault20260819(unittest.IsolatedAsyncioTestCase):
    """Принятая замена маршрута обязана быть записана ДО spawn'а задачи.

    Residual ревью 2026-08-14: task создавался раньше `_write_status()`, и при
    локальном отказе записи status/heartbeat IPC возвращал ошибку, а фоновая
    задача продолжала работу и могла заменить маршрут. Проверяем оба файла
    записи: отказ любого из них оставляет маршрут нетронутым."""

    async def test_status_write_failure_leaves_no_background_repair(self):
        for target in ("status", "heartbeat"):
            with self.subTest(target=target):
                with tempfile.TemporaryDirectory() as temporary:
                    paths = make_paths(Path(temporary))
                    seed_locked(paths, watch_phase="active")
                    old_node_bytes = paths.vpn_active_node.read_bytes()
                    fetched = []

                    async def fetch(source):
                        fetched.append(source)
                        return [copy.deepcopy(VPN_NODE)]

                    async def probe(*_args):
                        return True

                    runtime = FakeVPNRuntime(paths.private_dir)
                    runtime.ready = True
                    collector = Collector(
                        paths,
                        vpn_runtime_factory=lambda _private: runtime,
                        subscription_fetcher=fetch,
                        telegram_probe_function=probe,
                        clock=lambda: NOW,
                    )
                    real_json = collector_module.atomic_write_json
                    real_bytes = collector_module.atomic_write_bytes

                    def fail_json(path, value, mode=0o600):
                        if target == "status" and path == paths.status:
                            raise OSError("simulated status write failure")
                        real_json(path, value, mode)

                    def fail_bytes(path, value, mode=0o600):
                        if target == "heartbeat" and path == paths.heartbeat:
                            raise OSError("simulated heartbeat write failure")
                        real_bytes(path, value, mode)

                    with patch.object(
                        collector_module, "atomic_write_json",
                        side_effect=fail_json,
                    ), patch.object(
                        collector_module, "atomic_write_bytes",
                        side_effect=fail_bytes,
                    ):
                        with self.assertRaises(OSError):
                            await collector.replace_vpn(
                                "https://subscription.example/status-fault")
                    # Задача, если бы её всё-таки создали, успела бы сходить
                    # за подпиской и поднять узел за эти витки цикла.
                    for _ in range(5):
                        await asyncio.sleep(0)

                    self.assertIsNone(collector._vpn_repair_task)
                    self.assertEqual(fetched, [])
                    self.assertEqual(runtime.starts, [])
                    self.assertEqual(
                        paths.vpn_active_node.read_bytes(), old_node_bytes)
                    status = await collector.public_status()
                    self.assertFalse(status["vpn_repairing"])
                    self.assertEqual(status["vpn_repair_state"], "idle")
                    self.assertIsNone(status["vpn_repair_error_type"])


class CollectorV2Tests(unittest.IsolatedAsyncioTestCase):

    async def test_configure_snapshots_node_starts_vpn_before_settings_and_never_persists_url(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            secret_url = (
                "https://subscription.example/client?token=never-persist-this")
            trace = []
            runtime = FakeVPNRuntime(paths.private_dir, trace)
            fetched = []

            async def fetch(url):
                fetched.append(url)
                return [copy.deepcopy(VPN_NODE)]

            original_save = collector_module.save_initial_config

            def assert_vpn_precedes_settings(*args):
                self.assertTrue(runtime.ready)
                self.assertTrue(paths.vpn_active_node.exists())
                trace.append("settings_commit")
                return original_save(*args)

            collector = Collector(
                paths,
                vpn_runtime_factory=lambda _private: runtime,
                subscription_fetcher=fetch,
                clock=lambda: NOW,
            )
            with patch.object(
                    collector_module, "save_initial_config",
                    side_effect=assert_vpn_precedes_settings):
                status = await collector.configure(configure_payload(secret_url))

            self.assertEqual(fetched, [secret_url])
            self.assertEqual(trace, ["vpn_stop", "vpn_start", "settings_commit"])
            self.assertTrue(status["vpn_configured"])
            self.assertTrue(status["vpn_ready"])
            self.assertFalse(status["vpn_migration_required"])
            self.assertEqual(read_json(paths.vpn_active_node), VPN_NODE)
            persisted = b"".join(
                path.read_bytes() for path in (
                    paths.settings, paths.credentials, paths.known_hosts,
                    paths.vpn_active_node,
                ) if path.exists()
            )
            self.assertNotIn(secret_url.encode(), persisted)

    async def test_legacy_configuration_requires_reset_and_never_touches_telegram(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            paths.ensure()
            atomic_write_json(paths.settings, {
                "schema": SETTINGS_SCHEMA, "phase": "configured",
                "chat_locked": False, "openrouter_model": "anthropic/example",
                "upload": {"host": "receiver.example", "port": 22, "user": "root"},
                "consent": {"scope": CONSENT_SCOPE,
                            "granted_at": "2026-08-04T00:00:00Z",
                            "expires_at": "2026-08-05T00:00:00Z"},
            })
            atomic_write_json(paths.credentials, {
                "schema": CREDENTIALS_SCHEMA, "telegram_api_id": 1,
                "telegram_api_hash": "a" * 32,
                "openrouter_api_key": "secret-key-123456",
            })
            runtime = FakeVPNRuntime(paths.private_dir)
            gateway_calls = []
            collector = Collector(
                paths,
                gateway_factory=lambda *_args: gateway_calls.append(_args),
                vpn_runtime_factory=lambda _private: runtime,
                clock=lambda: NOW,
            )
            collector._setup_deadline_mono = collector.monotonic() + 3600

            status = await collector.public_status()
            self.assertFalse(status["vpn_configured"])
            self.assertFalse(status["vpn_ready"])
            self.assertTrue(status["vpn_migration_required"])
            with self.assertRaises(VPNMigrationRequiredError):
                await collector.send_code("+15555550123")
            self.assertEqual(gateway_calls, [])
            self.assertFalse(paths.telegram_session_outstanding.exists())

    async def test_configure_failure_cleans_partial_files_even_if_vpn_stop_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            runtime = FakeVPNRuntime(paths.private_dir)

            async def fetch(_url):
                return [copy.deepcopy(VPN_NODE)]

            def partial_save(target_paths, *_args):
                atomic_write_json(target_paths.settings, {"partial": True})
                atomic_write_json(target_paths.credentials, {"partial": True})
                atomic_write_bytes(target_paths.known_hosts, b"partial\n")
                runtime.stop_error = RuntimeError("child reap failed")
                raise OSError("config fsync failed")

            collector = Collector(
                paths,
                vpn_runtime_factory=lambda _private: runtime,
                subscription_fetcher=fetch,
                clock=lambda: NOW,
            )
            with patch.object(
                collector_module, "save_initial_config", side_effect=partial_save,
            ):
                with self.assertRaises(OSError):
                    await collector.configure(
                        configure_payload("https://subscription.example/secret"))

            for path in (
                paths.vpn_active_node, paths.settings, paths.credentials,
                paths.known_hosts,
            ):
                self.assertFalse(path.exists(), path)

    async def test_reset_overtakes_send_code_blocked_in_vpn_start(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            paths.ensure()
            atomic_write_json(paths.settings, {
                "schema": SETTINGS_SCHEMA, "phase": "configured",
                "chat_locked": False, "openrouter_model": "anthropic/example",
                "upload": {"host": "receiver.example", "port": 22, "user": "root"},
                "consent": {"scope": CONSENT_SCOPE,
                            "granted_at": "2026-08-04T00:00:00Z",
                            "expires_at": "2026-08-05T00:00:00Z"},
            })
            atomic_write_json(paths.credentials, {
                "schema": CREDENTIALS_SCHEMA, "telegram_api_id": 12345,
                "telegram_api_hash": "a" * 32,
                "openrouter_api_key": "sk-or-test-secret",
            })
            atomic_write_json(paths.vpn_active_node, VPN_NODE)
            gateway = FakeGateway(paths)
            runtime = BlockingVPNRuntime(paths.private_dir)
            collector = Collector(
                paths, gateway_factory=lambda *_: gateway,
                vpn_runtime_factory=lambda _private: runtime,
                clock=lambda: NOW,
            )
            collector._setup_deadline_mono = collector.monotonic() + 3600

            send = asyncio.create_task(collector.send_code("+15555550123"))
            await runtime.start_entered.wait()
            reset = asyncio.create_task(collector.revoke_and_reset())
            while not collector.revoked.is_set():
                await asyncio.sleep(0)
            self.assertTrue(paths.revocation_warning.exists())
            reset.cancel()
            reset.cancel()
            runtime.allow_start.set()

            with self.assertRaisesRegex(RuntimeError, "revocation|required|reset"):
                await send
            with self.assertRaises(asyncio.CancelledError):
                await reset

            self.assertEqual(gateway.send_code_calls, 0)
            self.assertFalse(paths.telegram_session.exists())
            self.assertFalse(paths.telegram_session_outstanding.exists())
            for path in paths.reset_files():
                self.assertFalse(path.exists(), path)
            self.assertFalse(paths.revocation_warning.exists())

    async def test_reset_overtakes_configure_blocked_in_vpn_start(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            runtime = BlockingVPNRuntime(paths.private_dir)

            async def fetch(_url):
                return [copy.deepcopy(VPN_NODE)]

            collector = Collector(
                paths,
                vpn_runtime_factory=lambda _private: runtime,
                subscription_fetcher=fetch,
                clock=lambda: NOW,
            )
            configure = asyncio.create_task(collector.configure(
                configure_payload("https://subscription.example/secret")))
            await runtime.start_entered.wait()
            reset = asyncio.create_task(collector.revoke_and_reset())
            while not collector.revoked.is_set():
                await asyncio.sleep(0)
            runtime.allow_start.set()

            with self.assertRaisesRegex(RuntimeError, "revocation|required|reset"):
                await configure
            result = await reset

            self.assertEqual(result["last_result"], "reset")
            for path in (
                paths.vpn_active_node, paths.settings, paths.credentials,
                paths.known_hosts, paths.revocation_warning,
            ):
                self.assertFalse(path.exists(), path)

    async def test_dead_vpn_reset_never_attempts_direct_logout_and_requires_manual_revocation(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.start_error = RuntimeError("dead VPN")
            collector = Collector(
                paths, gateway_factory=lambda *_: gateway,
                vpn_runtime_factory=lambda _private: runtime,
                clock=lambda: NOW,
            )

            result = await collector.revoke_and_reset()

            self.assertEqual(gateway.logout_calls, 0)
            self.assertTrue(result["revocation_required"])
            self.assertEqual(
                result["last_error_type"], "TelegramLogoutUnconfirmed")
            self.assertTrue(paths.revocation_warning.exists())
            self.assertFalse(paths.vpn_active_node.exists())

    async def test_vpn_stop_failure_cannot_block_exact_reset_cleanup(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.stop_error = RuntimeError("child reap failed")
            collector = Collector(
                paths, vpn_runtime_factory=lambda _private: runtime,
                clock=lambda: NOW,
            )

            result = await collector.revoke_and_reset()

            self.assertTrue(result["revocation_required"])
            self.assertTrue(paths.revocation_warning.exists())
            for path in paths.reset_files():
                self.assertFalse(path.exists(), path)

    async def test_restart_with_revocation_warning_blocks_runtime_before_receiver(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            atomic_write_json(paths.revocation_warning, {
                "schema": "sunny.personal-chats.revocation-warning.v1",
                "warning": "TelegramLogoutUnconfirmed",
                "created_at": "2026-08-04T00:30:00Z",
            })
            gateway = FakeGateway(paths)
            transport = FakeTransport(paths, gate())
            runtime = FakeVPNRuntime(paths.private_dir)
            collector = Collector(
                paths,
                gateway_factory=lambda *_: gateway,
                transport_factory=lambda *_: transport,
                vpn_runtime_factory=lambda _private: runtime,
                clock=lambda: NOW,
            )

            result = await collector.run_once()

            self.assertEqual(result["last_result"], "error")
            self.assertEqual(result["last_error_type"], "RuntimeError")
            self.assertEqual(transport.gate_calls, 0)
            self.assertEqual(gateway.peer_tops_calls, 0)
            self.assertEqual(gateway.fetch_calls, [])
            self.assertEqual(runtime.starts, [])

    async def test_gateway_receives_only_exact_proxy_after_vpn_readiness(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            runtime = FakeVPNRuntime(paths.private_dir)
            gateway_args = []

            def gateway_factory(*args):
                gateway_args.append(args)
                return FakeGateway(paths)

            collector = Collector(
                paths, gateway_factory=gateway_factory,
                vpn_runtime_factory=lambda _private: runtime,
                clock=lambda: NOW,
            )
            await collector._ensure_vpn()
            collector._gateway(load_credentials(paths))

            self.assertEqual(gateway_args, [(
                12345, "a" * 32,
                {"proxy_type": "socks5", "addr": "127.0.0.1",
                 "port": 7891, "rdns": True},
            )])
            self.assertTrue(runtime.ready)

    async def test_close_reaps_vpn_child(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            atomic_write_json(paths.vpn_active_node, VPN_NODE)
            runtime = FakeVPNRuntime(paths.private_dir)
            collector = Collector(
                paths,
                vpn_runtime_factory=lambda _private: runtime,
                clock=lambda: NOW,
            )
            await collector._ensure_vpn()
            self.assertTrue(runtime.ready)

            await collector.close()

            self.assertFalse(runtime.ready)
            self.assertGreaterEqual(runtime.stop_calls, 2)

    async def test_run_before_explicit_activation_never_contacts_receiver_or_telegram(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths)
            gateway = FakeGateway(paths)
            transport = FakeTransport(paths, gate())
            result = await collector_for(paths, gateway, transport).run_once()
            self.assertEqual(result["last_result"], "activation_required")
            self.assertEqual(transport.gate_calls, 0)
            self.assertEqual(gateway.snapshot_calls, 0)
            self.assertEqual(gateway.peer_tops_calls, 0)
            self.assertEqual(gateway.read_batches, [])

    async def test_select_chats_is_sorted_immutable_and_reads_no_history(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            paths.ensure()
            atomic_write_json(paths.settings, {
                "schema": SETTINGS_SCHEMA, "phase": "dialogs_listed",
                "chat_locked": False, "openrouter_model": "anthropic/example",
                "upload": {"host": "receiver.example", "port": 22, "user": "root"},
                "consent": {"scope": CONSENT_SCOPE,
                            "granted_at": "2026-08-04T00:00:00Z",
                            "expires_at": "2026-08-05T00:00:00Z"},
            })
            atomic_write_json(paths.credentials, {
                "schema": CREDENTIALS_SCHEMA, "telegram_api_id": 1,
                "telegram_api_hash": "a" * 32, "openrouter_api_key": "secret-key-123456",
            })
            atomic_write_bytes(paths.telegram_session, b"session")
            gateway = FakeGateway(paths)
            atomic_write_json(paths.dialog_candidates, {
                "schema": DIALOG_CANDIDATES_SCHEMA,
                "selection_id": SELECTION_ID,
                "dialogs": [row.as_private_dict() for row in reversed(gateway.dialogs)],
            })

            async def keygen(_paths, source_id):
                uuid.UUID(source_id)
                return "ssh-ed25519 AAAAtest source", "SHA256:test"

            collector = Collector(
                paths, gateway_factory=lambda *_: gateway,
                keygen_function=keygen, clock=lambda: NOW)
            collector._setup_deadline_mono = collector.monotonic() + 3600
            with self.assertRaisesRegex(ValueError, "stale"):
                await collector.select_chats({
                    "selection_id": "32345678-1234-4678-9234-567812345678",
                    "chat_ids": CHAT_IDS,
                })
            with self.assertRaisesRegex(ValueError, "chat_id is invalid"):
                await collector.select_chats({
                    "selection_id": SELECTION_ID,
                    "chat_ids": [f" {CHAT_IDS[0]}", CHAT_IDS[1]],
                })
            with self.assertRaisesRegex(ValueError, "chat_id is invalid"):
                await collector.select_chats({
                    "selection_id": SELECTION_ID,
                    "chat_ids": [float(CHAT_IDS[0]), CHAT_IDS[1]],
                })
            corrupted = read_json(paths.dialog_candidates)
            corrupted["unexpected"] = True
            atomic_write_json(paths.dialog_candidates, corrupted)
            with self.assertRaisesRegex(ValueError, "dialog candidates are invalid"):
                await collector.select_chats({
                    "selection_id": SELECTION_ID, "chat_ids": CHAT_IDS,
                })
            del corrupted["unexpected"]
            atomic_write_json(paths.dialog_candidates, corrupted)
            status = await collector.select_chats({
                "selection_id": SELECTION_ID,
                "chat_ids": list(reversed(CHAT_IDS)),
            })
            self.assertEqual([row["chat_id"] for row in status["chats"]], CHAT_IDS)
            settings = read_json(paths.settings)
            self.assertEqual([row["initial_message_id"] for row in settings["chats"]], [0, 0])
            self.assertFalse(paths.watch_state.exists())
            self.assertEqual(gateway.snapshot_calls, 0)
            self.assertEqual(gateway.peer_tops_calls, 0)
            with self.assertRaises(RuntimeError):
                await collector.select_chats({
                    "selection_id": SELECTION_ID, "chat_ids": CHAT_IDS,
                })

            collector.trigger_run = lambda: True
            activated = await collector.activate_monitoring()
            self.assertEqual(activated["monitoring_phase"], "activation_requested")
            self.assertEqual(read_json(paths.watch_state)["phase"], "activation_requested")

    async def test_message_links_resolve_without_fetching_the_linked_message(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            paths.ensure()
            atomic_write_json(paths.settings, {
                "schema": SETTINGS_SCHEMA, "phase": "authenticated",
                "chat_locked": False, "openrouter_model": "anthropic/example",
                "upload": {"host": "receiver.example", "port": 22, "user": "root"},
                "consent": {"scope": CONSENT_SCOPE,
                            "granted_at": "2026-08-04T00:00:00Z",
                            "expires_at": "2026-08-05T00:00:00Z"},
            })
            atomic_write_json(paths.credentials, {
                "schema": CREDENTIALS_SCHEMA, "telegram_api_id": 1,
                "telegram_api_hash": "a" * 32,
                "openrouter_api_key": "secret-key-123456",
            })
            atomic_write_bytes(paths.telegram_session, b"session")
            atomic_write_json(paths.vpn_active_node, VPN_NODE)
            gateway = FakeGateway(paths)
            runtime = FakeVPNRuntime(paths.private_dir)
            collector = Collector(
                paths, gateway_factory=lambda *_: gateway,
                vpn_runtime_factory=lambda _private: runtime,
                clock=lambda: NOW)
            collector._setup_deadline_mono = collector.monotonic() + 3600
            with self.assertRaisesRegex(ValueError, "1 to 16 message links"):
                await collector.resolve_chat_links([])
            with self.assertRaises(ValueError):
                await collector.resolve_chat_links(["https://t.me.evil.example/group/1"])
            with self.assertRaises(ValueError):
                await collector.resolve_chat_links(["https://t.me/contact/12345"])
            with self.assertRaises(ValueError):
                await collector.resolve_chat_links(["https://t.me/C/124/10"])
            with self.assertRaisesRegex(ValueError, "duplicate group locator"):
                await collector.resolve_chat_links([
                    "https://t.me/c/124/10",
                    "https://t.me/c/124/11",
                ])
            self.assertEqual(read_json(paths.settings)["phase"], "authenticated")
            self.assertEqual(gateway.resolve_calls, [])
            links = [
                "https://t.me/c/124/10",
                "https://t.me/public_group/20",
            ]
            result = await collector.resolve_chat_links(links)
            self.assertEqual(result["phase"], "dialogs_listed")
            self.assertEqual(gateway.resolve_calls, [links])
            self.assertEqual(
                read_json(paths.dialog_candidates)["dialogs"],
                [row.as_private_dict() for row in gateway.dialogs],
            )
            self.assertEqual(
                read_json(paths.dialog_candidates)["schema"],
                DIALOG_CANDIDATES_SCHEMA,
            )
            uuid.UUID(result["selection_id"])
            self.assertEqual(gateway.snapshot_calls, 0)
            self.assertEqual(gateway.peer_tops_calls, 0)
            self.assertEqual(gateway.boundary_calls, [])
            self.assertEqual(gateway.fetch_calls, [])
            persisted = paths.dialog_candidates.read_bytes() + paths.settings.read_bytes()
            self.assertNotIn(b"https://t.me/", persisted)

    async def test_link_resolution_attempt_is_durable_and_never_repeated_after_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            paths.ensure()
            atomic_write_json(paths.settings, {
                "schema": SETTINGS_SCHEMA, "phase": "authenticated",
                "chat_locked": False, "openrouter_model": "anthropic/example",
                "upload": {"host": "receiver.example", "port": 22, "user": "root"},
                "consent": {"scope": CONSENT_SCOPE,
                            "granted_at": "2026-08-04T00:00:00Z",
                            "expires_at": "2026-08-05T00:00:00Z"},
            })
            atomic_write_json(paths.credentials, {
                "schema": CREDENTIALS_SCHEMA, "telegram_api_id": 1,
                "telegram_api_hash": "a" * 32,
                "openrouter_api_key": "secret-key-123456",
            })
            atomic_write_bytes(paths.telegram_session, b"session")
            atomic_write_json(paths.vpn_active_node, VPN_NODE)
            gateway = FakeGateway(paths)

            async def fail_once(_session, links):
                self.assertEqual(
                    read_json(paths.settings)["phase"], "resolving_links")
                gateway.resolve_calls.append(list(links))
                raise TimeoutError("simulated")

            gateway.resolve_message_links = fail_once
            runtime = FakeVPNRuntime(paths.private_dir)
            collector = Collector(
                paths, gateway_factory=lambda *_: gateway,
                vpn_runtime_factory=lambda _private: runtime,
                clock=lambda: NOW)
            collector._setup_deadline_mono = collector.monotonic() + 3600
            links = ["https://t.me/c/124/10"]
            with self.assertRaises(TimeoutError):
                await collector.resolve_chat_links(links)
            self.assertEqual(read_json(paths.settings)["phase"], "resolving_links")
            self.assertFalse(paths.dialog_candidates.exists())
            with self.assertRaisesRegex(RuntimeError, "already been used"):
                await collector.resolve_chat_links(links)
            self.assertEqual(gateway.resolve_calls, [links])

    async def test_candidate_write_without_phase_commit_never_reenumerates(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            paths.ensure()
            atomic_write_json(paths.settings, {
                "schema": SETTINGS_SCHEMA, "phase": "authenticated",
                "chat_locked": False, "openrouter_model": "anthropic/example",
                "upload": {"host": "receiver.example", "port": 22, "user": "root"},
                "consent": {"scope": CONSENT_SCOPE,
                            "granted_at": "2026-08-04T00:00:00Z",
                            "expires_at": "2026-08-05T00:00:00Z"},
            })
            atomic_write_json(paths.credentials, {
                "schema": CREDENTIALS_SCHEMA, "telegram_api_id": 1,
                "telegram_api_hash": "a" * 32,
                "openrouter_api_key": "secret-key-123456",
            })
            atomic_write_bytes(paths.telegram_session, b"session")
            atomic_write_json(paths.vpn_active_node, VPN_NODE)
            gateway = FakeGateway(paths)
            runtime = FakeVPNRuntime(paths.private_dir)
            collector = Collector(
                paths, gateway_factory=lambda *_: gateway,
                vpn_runtime_factory=lambda _private: runtime,
                clock=lambda: NOW)
            collector._setup_deadline_mono = collector.monotonic() + 3600
            original_write = collector_module.atomic_write_json

            def fail_final_phase(path, value, mode=0o600):
                if path == paths.settings and value.get("phase") == "dialogs_listed":
                    raise OSError("simulated")
                return original_write(path, value, mode)

            links = [
                "https://t.me/c/124/10",
                "https://t.me/public_group/20",
            ]
            with patch.object(
                    collector_module, "atomic_write_json",
                    side_effect=fail_final_phase):
                with self.assertRaises(OSError):
                    await collector.resolve_chat_links(links)
            self.assertTrue(paths.dialog_candidates.exists())
            self.assertEqual(read_json(paths.settings)["phase"], "resolving_links")
            with self.assertRaisesRegex(RuntimeError, "already been used"):
                await collector.resolve_chat_links(links)
            self.assertEqual(gateway.resolve_calls, [links])

    async def test_baseline_upload_is_durable_before_receiver_ack_and_read_batch(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="activation_requested")
            trace = []
            gateway = FakeGateway(paths, trace)
            transport = FakeTransport(paths, gate(baseline_required=True), trace)

            original_assert = transport.assert_pending_monitor_before_upload
            def assert_baseline_order():
                original_assert()
                self.assertEqual(read_json(paths.watch_state)["phase"],
                                 "activation_requested")
            transport.assert_pending_monitor_before_upload = assert_baseline_order

            result = await collector_for(paths, gateway, transport).run_once()
            self.assertEqual(result["last_result"], "watched_not_due")
            self.assertEqual(transport.monitor_uploads[0]["kind"], "baseline")
            self.assertEqual(trace[:4], ["status", "snapshot", "monitor_upload", "read_batch"])
            self.assertFalse(paths.monitor_pending.exists())
            state = read_json(paths.watch_state)
            self.assertEqual(state["phase"], "active")
            self.assertTrue(all(row["read_acked_through_message_id"]
                                == row["scan_through_message_id"]
                                for row in state["chats"]))

    async def test_activation_completes_baseline_reads_then_digest_in_same_tick(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="activation_requested")
            trace = []
            gateway = FakeGateway(paths, trace)
            transport = FakeTransport(
                paths, gate(baseline_required=True, digest_due=True), trace)
            digest_calls = []

            result = await collector_for(
                paths, gateway, transport, digest_calls).run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            self.assertEqual(read_json(paths.watch_state)["phase"], "active")
            self.assertEqual(len(gateway.read_batches), 1)
            self.assertEqual(len(digest_calls), 1)
            self.assertEqual(len(transport.digest_uploads), 1)
            # Утренняя пометка идёт после выпуска: вершины равны только что
            # подтверждённому baseline, поэтому второй пометки нет вовсе.
            self.assertEqual(
                trace,
                ["status", "snapshot", "monitor_upload", "read_batch",
                 "status", "digest_upload", "tops"],
            )

    async def test_partial_baseline_read_retries_only_failed_peer_then_allows_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="activation_requested")
            gateway = FakeGateway(paths)
            gateway.read_failures = [CHAT_IDS[0]]
            transport = FakeTransport(
                paths, gate(baseline_required=True, digest_due=True))
            digest_calls = []
            collector = collector_for(paths, gateway, transport, digest_calls)

            first = await collector.run_once()

            self.assertEqual(first["last_result"], "baseline_read_pending")
            self.assertEqual(first["read_ack_result"], "read_ack_partial")
            self.assertEqual(read_json(paths.watch_state)["phase"],
                             "baseline_read_pending")
            self.assertEqual(gateway.snapshot_calls, 1)
            self.assertEqual(len(transport.monitor_uploads), 1)
            self.assertEqual(transport.digest_uploads, [])
            self.assertEqual(digest_calls, [])

            gateway.read_failures = []
            second = await collector.run_once()

            self.assertEqual(second["last_result"], "uploaded_digest")
            self.assertEqual(read_json(paths.watch_state)["phase"], "active")
            self.assertEqual(gateway.snapshot_calls, 1)
            self.assertEqual(gateway.peer_tops_calls, 1)
            self.assertEqual(len(transport.monitor_uploads), 1)
            self.assertEqual(
                [row[0] for row in gateway.read_batches[1]], [CHAT_IDS[0]])
            self.assertEqual(len(digest_calls), 1)
            self.assertEqual(len(transport.digest_uploads), 1)

    async def test_lost_baseline_ack_reconciles_before_first_read_without_reupload(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="activation_requested")
            gateway = FakeGateway(paths)
            transport = FakeTransport(paths, gate(baseline_required=True))
            transport.lose_monitor_ack = True
            collector = collector_for(paths, gateway, transport)
            first = await collector.run_once()
            self.assertEqual(first["last_result"], "error")
            self.assertTrue(paths.monitor_pending.exists())
            self.assertEqual(gateway.read_batches, [])
            self.assertEqual(read_json(paths.watch_state)["phase"], "activation_requested")

            second = await collector.run_once()
            self.assertEqual(second["last_result"], "watched_not_due")
            self.assertEqual(len(transport.monitor_uploads), 1)
            self.assertFalse(paths.monitor_pending.exists())
            self.assertEqual(read_json(paths.watch_state)["phase"], "active")
            self.assertEqual(len(gateway.read_batches), 1)

    async def test_fsynced_watch_state_with_stale_monitor_pending_reconciles(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="activation_requested")
            gateway = FakeGateway(paths)
            transport = FakeTransport(paths, gate(baseline_required=True))
            collector = collector_for(paths, gateway, transport)
            self.assertEqual((await collector.run_once())["last_result"],
                             "watched_not_due")
            payload = transport.monitor_uploads[0]
            checkpoint = read_json(paths.watch_state)
            atomic_write_bytes(
                paths.monitor_pending, canonical_monitor_bytes(payload), 0o600)

            recovered = await collector.run_once()

            # Досылка — служебная работа цепочки; выпуска и пометки за день
            # больше не нужно, поэтому тик на этом и заканчивается.
            self.assertEqual(recovered["last_result"], "monitor_service_done")
            self.assertFalse(paths.monitor_pending.exists())
            self.assertEqual(read_json(paths.watch_state), checkpoint)
            self.assertEqual(gateway.snapshot_calls, 1)
            self.assertEqual(len(transport.monitor_uploads), 1)

    async def test_morning_ack_advances_only_local_cursor_to_the_top(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.tops = {CHAT_IDS[0]: 12, CHAT_IDS[1]: 23}
            transport = FakeTransport(paths, gate())
            result = await collector_for(paths, gateway, transport).run_once()
            self.assertEqual(result["last_result"], "watched_not_due")
            self.assertEqual(transport.monitor_uploads, [])
            state = read_json(paths.watch_state)
            self.assertEqual([row["scan_through_message_id"] for row in state["chats"]],
                             [12, 23])
            self.assertEqual([row["read_acked_through_message_id"] for row in state["chats"]],
                             [12, 23])
            self.assertEqual(
                [row["through_message_id"] for row in state["monitor_cursors"]],
                [10, 20],
            )
            self.assertEqual(len(gateway.read_batches), 1)

    async def test_morning_ack_never_moves_a_cursor_backwards(self):
        """Вершина ниже подтверждённого (удалённые сообщения) не откатывает
        курсор и не порождает пометки: подтверждать нечего."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.tops = {CHAT_IDS[0]: 7, CHAT_IDS[1]: 20}
            collector = collector_for(paths, gateway, FakeTransport(paths, gate()))

            result = await collector.run_once()

            self.assertEqual(result["read_ack_result"], "read_acked")
            self.assertEqual(gateway.read_batches, [])
            state = read_json(paths.watch_state)
            self.assertEqual(
                [row["scan_through_message_id"] for row in state["chats"]], [10, 20])

    async def test_receiver_monitor_rollback_blocks_all_telegram_calls(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            rollback = gate(monitor_sequence=1, monitor_previous=None)
            rollback["monitor"]["baseline_required"] = True
            rollback["monitor"]["cursors"] = [
                {"chat_id": chat_id, "through_message_id": 0} for chat_id in CHAT_IDS]
            transport = FakeTransport(paths, rollback)
            result = await collector_for(paths, gateway, transport).run_once()
            self.assertEqual(result["last_result"], "error")
            self.assertEqual(gateway.snapshot_calls, 0)
            self.assertEqual(gateway.peer_tops_calls, 0)
            self.assertEqual(gateway.read_batches, [])

    async def test_broken_first_peer_does_not_advance_it_or_block_good_second(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.top_failures = [CHAT_IDS[0]]
            gateway.tops[CHAT_IDS[1]] = 25
            result = await collector_for(
                paths, gateway, FakeTransport(paths, gate())).run_once()
            self.assertEqual(result["last_result"], "watched_not_due")
            self.assertEqual(result["failed_chat_count"], 1)
            self.assertEqual(result["read_ack_result"], "read_ack_partial")
            state = read_json(paths.watch_state)
            self.assertEqual(state["chats"][0]["scan_through_message_id"], 10)
            self.assertEqual(state["chats"][1]["scan_through_message_id"], 25)
            self.assertEqual([row[0] for row in gateway.read_batches[0]], [CHAT_IDS[1]])

    async def test_read_failure_is_redacted_and_other_chat_checkpoint_commits(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.tops = {CHAT_IDS[0]: 11, CHAT_IDS[1]: 21}
            gateway.read_failures = [CHAT_IDS[0]]
            result = await collector_for(
                paths, gateway, FakeTransport(paths, gate())).run_once()
            self.assertEqual(result["failed_chat_count"], 1)
            state = read_json(paths.watch_state)
            self.assertEqual(state["chats"][0]["read_acked_through_message_id"], 10)
            self.assertEqual(state["chats"][0]["read_pending_through_message_id"], 11)
            self.assertEqual(state["chats"][1]["read_acked_through_message_id"], 21)

    async def test_active_retry_batches_old_and_new_read_acks_after_one_snapshot(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            state = read_json(paths.watch_state)
            state["chats"][0].update({
                "scan_through_message_id": 11,
                "read_pending_through_message_id": 11,
                "read_acked_through_message_id": 10,
            })
            atomic_write_json(paths.watch_state, state)
            gateway = FakeGateway(paths)
            gateway.tops = {CHAT_IDS[0]: 12, CHAT_IDS[1]: 21}

            result = await collector_for(
                paths, gateway, FakeTransport(paths, gate())).run_once()

            self.assertEqual(result["last_result"], "watched_not_due")
            self.assertEqual(gateway.peer_tops_calls, 1)
            self.assertEqual(len(gateway.read_batches), 1)
            self.assertEqual(
                [(row[0], row[2]) for row in gateway.read_batches[0]],
                [(CHAT_IDS[0], 12), (CHAT_IDS[1], 21)],
            )

    async def test_first_daily_digest_uses_independent_zero_cursors_and_one_llm_call(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.boundary = {CHAT_IDS[0]: 100, CHAT_IDS[1]: 200}
            gateway.fetches = {
                CHAT_IDS[0]: FetchResult(101, [SelectedMessage(101, 7, NOW, "A")]),
                CHAT_IDS[1]: FetchResult(202, [SelectedMessage(201, 8, NOW, "B")]),
            }
            transport = FakeTransport(paths, gate(digest_due=True))
            digest_calls = []
            result = await collector_for(
                paths, gateway, transport, digest_calls).run_once()
            self.assertEqual(result["last_result"], "uploaded_digest")
            self.assertEqual(len(digest_calls), 1)
            self.assertEqual([chat.title for chat in digest_calls[0][0]], TITLES)
            self.assertEqual(len(transport.digest_uploads), 1)
            payload = transport.digest_uploads[0]
            self.assertEqual(
                [row["from_message_id_exclusive"] for row in payload["chat_ranges"]],
                [0, 0],
            )
            self.assertEqual(
                [call["start"] for call in gateway.fetch_calls], [100, 200])
            self.assertTrue(all(call["not_before"] == NOW - timedelta(hours=72)
                                for call in gateway.fetch_calls))
            watch = read_json(paths.watch_state)
            self.assertEqual(
                [row["through_message_id"] for row in watch["monitor_cursors"]],
                [10, 20],
            )

    async def test_any_daily_peer_error_aborts_whole_daily_upload(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.fetches[CHAT_IDS[1]] = RuntimeError("peer unavailable")
            transport = FakeTransport(paths, gate(digest_due=True))
            digest_calls = []
            result = await collector_for(
                paths, gateway, transport, digest_calls).run_once()
            self.assertEqual(result["last_result"], "error")
            self.assertEqual(digest_calls, [])
            self.assertEqual(transport.digest_uploads, [])
            self.assertFalse(paths.acknowledged.exists())

    async def test_daily_digest_upload_carries_only_sanitized_llm_usage(self):
        class MeteredDigest(str):
            pass

        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.fetches = {
                CHAT_IDS[0]: FetchResult(
                    101, [SelectedMessage(101, 7, NOW, "A")]),
                CHAT_IDS[1]: FetchResult(
                    201, [SelectedMessage(201, 8, NOW, "B")]),
            }
            transport = FakeTransport(paths, gate(digest_due=True))
            collector = collector_for(paths, gateway, transport)
            usage = {
                "prompt_tokens": 1200,
                "completion_tokens": 340,
                "reasoning_tokens": 210,
                "cost": 0.73,
                "upstream_cost": 0.70,
            }

            async def metered(*_args):
                result = MeteredDigest("Общий дайджест")
                result.llm_usage = usage
                return result

            collector.digest_function = metered
            result = await collector.run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            self.assertEqual(transport.digest_uploads[0]["llm_usage"], usage)

    async def test_crash_after_digest_checkpoint_before_pending_unlink_recovers(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            transport = FakeTransport(paths, gate(digest_due=True))
            collector = collector_for(paths, gateway, transport)
            self.assertEqual((await collector.run_once())["last_result"],
                             "uploaded_digest")
            payload = transport.digest_uploads[0]
            atomic_write_bytes(paths.pending, canonical_digest_bytes(payload), 0o600)

            recovered = await collector.run_once()

            self.assertEqual(recovered["last_result"], "watched_not_due")
            self.assertFalse(paths.pending.exists())
            self.assertEqual(read_json(paths.acknowledged)["content_sha256"],
                             payload["content_sha256"])

    async def test_lost_digest_receipt_reconciles_without_reupload_or_refetch(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            transport = FakeTransport(paths, gate(digest_due=True))
            transport.lose_digest_ack = True
            digest_calls = []
            collector = collector_for(paths, gateway, transport, digest_calls)

            first = await collector.run_once()

            self.assertEqual(first["last_result"], "error")
            self.assertTrue(paths.pending.exists())
            self.assertEqual(len(transport.digest_uploads), 1)
            self.assertEqual(len(gateway.fetch_calls), len(CHAT_IDS))
            self.assertEqual(len(digest_calls), 1)
            payload = transport.digest_uploads[0]

            recovered = await collector.run_once()

            self.assertEqual(recovered["last_result"], "watched_not_due")
            self.assertFalse(paths.pending.exists())
            self.assertEqual(len(transport.digest_uploads), 1)
            self.assertEqual(len(gateway.fetch_calls), len(CHAT_IDS))
            self.assertEqual(len(digest_calls), 1)
            self.assertEqual(read_json(paths.acknowledged)["content_sha256"],
                             payload["content_sha256"])

    async def test_public_status_hides_peer_hashes_snippets_and_credentials(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            public = await Collector(paths, clock=lambda: NOW).public_status()
            serialized = json.dumps(public, ensure_ascii=False, sort_keys=True)
            for forbidden in (
                    "access_hash", "openrouter_api_key", "telegram_api_hash",
                    "string-session", "snippet", "sk-or-test-secret"):
                self.assertNotIn(forbidden, serialized)
            self.assertEqual([row["chat_id"] for row in public["chats"]], CHAT_IDS)

    async def test_factory_reset_removes_both_pending_domains_and_watch_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            atomic_write_bytes(paths.pending, b"digest")
            atomic_write_bytes(paths.monitor_pending, b"monitor")
            gateway = FakeGateway(paths)
            runtime = FakeVPNRuntime(paths.private_dir)
            collector = Collector(
                paths, gateway_factory=lambda *_: gateway,
                vpn_runtime_factory=lambda _private: runtime,
                clock=lambda: NOW)
            result = await collector.revoke_and_reset()
            self.assertEqual(result["last_result"], "reset")
            self.assertEqual(gateway.logout_calls, 1)
            for path in paths.reset_files():
                self.assertFalse(path.exists(), str(path))


def sequenced_transport(paths, *values):
    """Транспорт, отдающий gate по очереди; последний повторяется."""

    class SequencedTransport(FakeTransport):
        def __init__(self):
            super().__init__(paths, values[0])
            self._values = list(values)

        async def gate(self, source_id, chat_ids, revoked):
            self.trace.append("status")
            self.gate_calls += 1
            if (source_id != SOURCE_ID or chat_ids != self.expected_chat_ids
                    or revoked.is_set()):
                raise AssertionError("invalid status binding")
            index = min(self.gate_calls - 1, len(self._values) - 1)
            return copy.deepcopy(self._values[index])

    return SequencedTransport()


class TestBugMonitorDigestStarvation20260814(
        unittest.IsolatedAsyncioTestCase):
    """Зависшая работа Telegram не должна съедать окно выпуска.

    2026-08-14 это был скан упоминаний; с 13.09.2026 скана нет, а утренняя
    пометка прочитанным идёт ПОСЛЕ выпуска, поэтому съесть его окно не
    может по построению. Осталась служебная работа цепочки (extension
    baseline) — для неё прежнее правило: таймаут в active-фазе пропускает к
    выпуску только через свежий authenticated gate."""

    async def test_hung_morning_read_ack_never_blocks_the_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")

            class HangingTopsGateway(FakeGateway):
                async def snapshot_peer_tops(self, *_args):
                    self.trace.append("tops")
                    await asyncio.Event().wait()

            trace = []
            gateway = HangingTopsGateway(paths, trace)
            transport = FakeTransport(paths, gate(digest_due=True), trace)
            digest_calls = []
            collector = collector_for(paths, gateway, transport, digest_calls)

            with patch.object(
                    collector_module, "TELEGRAM_FETCH_TIMEOUT_S", 0.01):
                result = await collector.run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            self.assertEqual(result["last_error_type"], "TimeoutError")
            self.assertEqual(result["read_ack_result"], "error")
            self.assertEqual(result["read_ack_error_type"], "TimeoutError")
            self.assertEqual(result["failed_chat_count"], len(CHAT_IDS))
            self.assertEqual(trace, ["status", "digest_upload", "tops"])
            self.assertEqual(len(digest_calls), 1)
            # Граница и выборка выпуска в этом тике ответили: маршрут жив, и
            # зависшая пометка — не повод гасить его перерезолвом.
            self.assertEqual(collector._telegram_stall_ticks, 0)

    async def test_monitor_timeout_before_active_phase_never_runs_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="activation_requested")

            class HangingBaselineGateway(FakeGateway):
                async def snapshot_tops(self, *_args):
                    await asyncio.Event().wait()

            gateway = HangingBaselineGateway(paths)
            transport = FakeTransport(paths, gate(
                baseline_required=True, digest_due=True,
            ))
            digest_calls = []
            collector = collector_for(paths, gateway, transport, digest_calls)

            with patch.object(
                    collector_module, "TELEGRAM_FETCH_TIMEOUT_S", 0.01):
                result = await collector.run_once()

            self.assertEqual(result["last_result"], "error")
            self.assertEqual(result["last_error_type"], "TimeoutError")
            self.assertEqual(digest_calls, [])
            self.assertEqual(transport.digest_uploads, [])

    async def test_due_digest_runs_after_extension_baseline_timeout_with_fresh_gate(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            order = seed_pending_extension(paths)

            class HangingExtensionGateway(FakeGateway):
                async def snapshot_tops(self, *_args):
                    await asyncio.Event().wait()

            gateway = extension_gateway(HangingExtensionGateway(paths), order)
            transport = FakeTransport(paths, extended_gate(digest_due=True))
            transport.expected_chat_ids = order
            digest_calls = []
            collector = collector_for(paths, gateway, transport, digest_calls)

            with patch.object(
                    collector_module, "TELEGRAM_FETCH_TIMEOUT_S", 0.01):
                result = await collector.run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            self.assertEqual(result["last_error_type"], "TimeoutError")
            self.assertEqual(result["failed_chat_count"], len(order))
            self.assertEqual(transport.gate_calls, 2)
            self.assertEqual(len(digest_calls), 1)
            self.assertEqual(transport.monitor_uploads, [])
            self.assertFalse(paths.monitor_pending.exists())
            # Чат, ждущий extension baseline, пометкой не трогается.
            watch = read_json(paths.watch_state)
            fresh = next(row for row in watch["chats"]
                         if row["chat_id"] == NEW_CHAT_ID)
            self.assertEqual(fresh["scan_through_message_id"], 0)
            self.assertNotIn(
                NEW_CHAT_ID,
                [row[0] for batch in gateway.read_batches for row in batch])
            self.assertEqual(result["read_ack_result"], "read_ack_partial")

    async def test_fresh_not_due_gate_after_timeout_never_fetches_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            order = seed_pending_extension(paths)

            class HangingExtensionGateway(FakeGateway):
                async def snapshot_tops(self, *_args):
                    await asyncio.Event().wait()

            gateway = extension_gateway(HangingExtensionGateway(paths), order)
            transport = sequenced_transport(
                paths, extended_gate(digest_due=True),
                extended_gate(digest_due=False),
            )
            transport.expected_chat_ids = order
            digest_calls = []
            collector = collector_for(paths, gateway, transport, digest_calls)

            with patch.object(
                    collector_module, "TELEGRAM_FETCH_TIMEOUT_S", 0.01):
                result = await collector.run_once()

            self.assertEqual(result["last_result"], "watched_not_due")
            self.assertEqual(result["last_error_type"], "TimeoutError")
            self.assertEqual(digest_calls, [])
            self.assertEqual(gateway.boundary_calls, [])
            self.assertEqual(gateway.fetch_calls, [])
            self.assertEqual(transport.digest_uploads, [])

    async def test_digest_chain_jump_blocks_the_whole_tick_including_read_ack(self):
        """Разрыв цепочки — не обычный отказ выпуска: пометка прочитанным в
        этом тике тоже не идёт."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            jumped = gate(
                digest_due=True, digest_sequence=2,
                digest_previous="a" * 64,
            )
            gateway = FakeGateway(paths)
            gateway.tops = {CHAT_IDS[0]: 15, CHAT_IDS[1]: 25}
            transport = FakeTransport(paths, jumped)
            digest_calls = []
            collector = collector_for(paths, gateway, transport, digest_calls)

            result = await collector.run_once()

            self.assertEqual(result["last_result"], "error")
            self.assertEqual(result["last_error_type"], "ReceiverChainError")
            self.assertEqual(digest_calls, [])
            self.assertEqual(gateway.boundary_calls, [])
            self.assertEqual(gateway.fetch_calls, [])
            self.assertEqual(transport.digest_uploads, [])
            self.assertEqual(gateway.peer_tops_calls, 0)
            self.assertEqual(gateway.read_batches, [])

    async def test_cancellation_during_digest_never_reaches_read_ack(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.fetches[CHAT_IDS[0]] = asyncio.CancelledError()
            transport = FakeTransport(paths, gate(digest_due=True))
            digest_calls = []
            result = await collector_for(
                paths, gateway, transport, digest_calls,
            ).run_once()

            self.assertEqual(result["last_result"], "revoked")
            self.assertEqual(digest_calls, [])
            self.assertEqual(transport.digest_uploads, [])
            self.assertEqual(gateway.peer_tops_calls, 0)
            self.assertEqual(gateway.read_batches, [])

    async def test_revocation_during_read_ack_is_fail_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")

            class CancelledTopsGateway(FakeGateway):
                async def snapshot_peer_tops(self, *_args):
                    raise asyncio.CancelledError

            gateway = CancelledTopsGateway(paths)
            transport = FakeTransport(paths, gate(digest_due=True))
            collector = collector_for(paths, gateway, transport)
            result = await collector.run_once()

            self.assertEqual(result["last_result"], "revoked")
            self.assertEqual(gateway.read_batches, [])
            self.assertIsNone(collector._read_ack_done)


class TestBugOnlinePresence20260913(unittest.IsolatedAsyncioTestCase):
    """Telegram трогается только в утреннем окне приёмника.

    13.09.2026 Иван подтвердил: пока collector раз в минуту проходил по
    Telegram (gate → TelegramClient → скан → read-ACK), контакты постоянно
    видели его «в сети»; с выключенным приложением — нет. Какой именно запрос
    даёт online, неизвестно, поэтому решение — касаться Telegram коротким
    утренним окном 08:00–09:45 МСК: сначала выпуск, затем одна пометка
    прочитанным за день. Упоминания больше не собираются и не доставляются,
    «@» остаётся. Остальные тики — только gate к приёмнику."""

    WINDOW = {
        "prepare_not_before": "2026-08-04T08:00:00+03:00",
        "accept_until": "2026-08-04T09:45:00+03:00",
    }

    def _gate(self, server_time, **kwargs):
        return gate(server_time=server_time, **self.WINDOW, **kwargs)

    @staticmethod
    def _counting(collector, gateway):
        constructed = []

        def factory(*args):
            constructed.append(args)
            return gateway

        collector.gateway_factory = factory
        return constructed

    async def test_outside_window_only_the_receiver_is_contacted(self):
        # Часы Umbrel (NOW = 00:30Z) тоже вне окна, но решает время
        # приёмника; оно и двигается в этом тесте.
        cases = {
            "before": dict(server_time="2026-08-04T04:59:59Z"),
            "after": dict(server_time="2026-08-04T06:45:01Z"),
            "after_even_if_due": dict(
                server_time="2026-08-04T06:45:01Z", digest_due=True),
        }
        for name, options in cases.items():
            with self.subTest(case=name), \
                    tempfile.TemporaryDirectory() as temporary:
                paths = make_paths(Path(temporary))
                seed_locked(paths, watch_phase="active")
                gateway = FakeGateway(paths)
                gateway.tops = {CHAT_IDS[0]: 99, CHAT_IDS[1]: 99}
                transport = FakeTransport(paths, self._gate(**options))
                runtime = FakeVPNRuntime(paths.private_dir)
                collector = collector_for(
                    paths, gateway, transport, runtime=runtime)
                constructed = self._counting(collector, gateway)
                collector._telegram_stall_ticks = 2
                before = paths.watch_state.read_bytes()
                paths.heartbeat.unlink()

                result = await collector.run_once()

                self.assertEqual(result["last_result"], "idle")
                self.assertIsNone(result["last_error_type"])
                self.assertEqual(transport.gate_calls, 1)
                self.assertEqual(constructed, [])
                self.assertEqual(runtime.starts, [])
                self.assertEqual(gateway.peer_tops_calls, 0)
                self.assertEqual(gateway.read_batches, [])
                self.assertEqual(gateway.fetch_calls, [])
                self.assertEqual(collector._telegram_stall_ticks, 2)
                self.assertEqual(paths.watch_state.read_bytes(), before)
                self.assertTrue(paths.heartbeat.exists())

    async def test_monitor_chain_is_verified_on_idle_tick_outside_window(self):
        """Пустой тик вне окна не пропускает сверку цепочки monitor.

        Ревью суточного режима 13.09.2026. Вне окна тик ходит только к
        приёмнику, но и там прыжок или откат его цепочки обязан ронять тик
        до решения «idle»: иначе разрыв молчал бы почти сутки. Отказ случается
        до VPN и клиента, поэтому о маршруте Telegram он ничего не говорит и
        счётчик stall не трогает."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            transport = FakeTransport(paths, self._gate(
                "2026-08-04T12:00:00Z", monitor_sequence=99,
                monitor_previous="c" * 64))
            runtime = FakeVPNRuntime(paths.private_dir)
            collector = collector_for(paths, gateway, transport, runtime=runtime)
            constructed = self._counting(collector, gateway)
            collector._telegram_stall_ticks = 2
            before = paths.watch_state.read_bytes()

            result = await collector.run_once()

            self.assertEqual(result["last_result"], "error")
            self.assertEqual(result["last_error_type"], "ReceiverChainError")
            self.assertEqual(transport.gate_calls, 1)
            self.assertEqual(runtime.starts, [])
            self.assertEqual(constructed, [])
            self.assertEqual(collector._telegram_stall_ticks, 2)
            self.assertEqual(paths.watch_state.read_bytes(), before)

    async def test_window_boundaries_are_inclusive_by_receiver_time(self):
        for server_time in ("2026-08-04T05:00:00Z", "2026-08-04T06:45:00Z"):
            with self.subTest(server_time=server_time), \
                    tempfile.TemporaryDirectory() as temporary:
                paths = make_paths(Path(temporary))
                seed_locked(paths, watch_phase="active")
                gateway = FakeGateway(paths)
                transport = FakeTransport(paths, self._gate(server_time))
                collector = collector_for(paths, gateway, transport)

                result = await collector.run_once()

                self.assertEqual(result["last_result"], "watched_not_due")
                self.assertEqual(result["read_ack_result"], "read_acked")
                self.assertEqual(gateway.peer_tops_calls, 1)

    async def test_in_window_digest_goes_first_then_read_ack_to_the_top(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            trace = []
            gateway = FakeGateway(paths, trace)
            gateway.tops = {CHAT_IDS[0]: 41, CHAT_IDS[1]: 57}
            transport = FakeTransport(
                paths, self._gate("2026-08-04T05:10:00Z", digest_due=True), trace)

            result = await collector_for(paths, gateway, transport).run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            self.assertEqual(result["read_ack_result"], "read_acked")
            self.assertIsNone(result["last_error_type"])
            self.assertEqual(
                trace, ["status", "digest_upload", "tops", "read_batch"])
            self.assertEqual(
                [(row[0], row[2]) for row in gateway.read_batches[0]],
                [(CHAT_IDS[0], 41), (CHAT_IDS[1], 57)])
            state = read_json(paths.watch_state)
            self.assertEqual(
                [row["read_acked_through_message_id"] for row in state["chats"]],
                [41, 57])
            # Удалённая цепочка monitor при этом не двигается и не пополняется.
            self.assertEqual(
                [row["through_message_id"] for row in state["monitor_cursors"]],
                [10, 20])
            self.assertEqual(transport.monitor_uploads, [])

    async def test_read_ack_failure_does_not_block_the_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")

            class BrokenTopsGateway(FakeGateway):
                async def snapshot_peer_tops(self, *_args):
                    raise ConnectionError("Telegram refused")

            gateway = BrokenTopsGateway(paths)
            transport = FakeTransport(
                paths, self._gate("2026-08-04T05:10:00Z", digest_due=True))
            collector = collector_for(paths, gateway, transport)

            result = await collector.run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            self.assertEqual(len(transport.digest_uploads), 1)
            self.assertEqual(result["last_error_type"], "ConnectionError")
            self.assertEqual(result["read_ack_result"], "error")
            self.assertEqual(result["read_ack_error_type"], "ConnectionError")
            self.assertEqual(result["failed_chat_count"], len(CHAT_IDS))
            self.assertIsNone(collector._read_ack_done)

    async def test_digest_failure_does_not_block_the_read_ack(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.tops = {CHAT_IDS[0]: 41, CHAT_IDS[1]: 57}
            gateway.fetches[CHAT_IDS[1]] = RuntimeError("peer unavailable")
            transport = FakeTransport(
                paths, self._gate("2026-08-04T05:10:00Z", digest_due=True))

            result = await collector_for(paths, gateway, transport).run_once()

            self.assertEqual(result["last_result"], "error")
            self.assertEqual(result["last_error_type"], "RuntimeError")
            self.assertEqual(transport.digest_uploads, [])
            self.assertEqual(result["read_ack_result"], "read_acked")
            self.assertEqual(result["failed_chat_count"], 0)
            self.assertEqual(len(gateway.read_batches), 1)
            state = read_json(paths.watch_state)
            self.assertEqual(
                [row["read_acked_through_message_id"] for row in state["chats"]],
                [41, 57])

    async def test_read_ack_runs_once_per_digest_date(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.tops = {CHAT_IDS[0]: 41, CHAT_IDS[1]: 57}
            transport = FakeTransport(paths, self._gate("2026-08-04T05:10:00Z"))
            runtime = FakeVPNRuntime(paths.private_dir)
            collector = collector_for(paths, gateway, transport, runtime=runtime)

            first = await collector.run_once()
            self.assertEqual(first["read_ack_result"], "read_acked")
            self.assertEqual(gateway.peer_tops_calls, 1)

            # Тот же день, в окне, новые сообщения: второго касания нет.
            gateway.tops = {CHAT_IDS[0]: 45, CHAT_IDS[1]: 60}
            constructed = self._counting(collector, gateway)
            transport.value = self._gate("2026-08-04T05:15:00Z")
            second = await collector.run_once()
            self.assertEqual(second["last_result"], "idle")
            self.assertEqual(constructed, [])
            self.assertEqual(gateway.peer_tops_calls, 1)
            self.assertEqual(len(gateway.read_batches), 1)
            # Исход утренней пометки виден и на пустом тике.
            self.assertEqual(second["read_ack_result"], "read_acked")

            # Следующий день — снова одна пометка.
            transport.value = gate(
                server_time="2026-08-05T05:10:00Z", digest_date="2026-08-05",
                prepare_not_before="2026-08-05T08:00:00+03:00",
                accept_until="2026-08-05T09:45:00+03:00",
            )
            # Согласие продлено на следующие сутки: иначе время приёмника
            # вышло бы за его срок и тик честно остановился бы как revoked.
            settings = read_json(paths.settings)
            settings["consent"]["expires_at"] = "2026-08-06T00:00:00Z"
            atomic_write_json(paths.settings, settings)
            third = await collector.run_once()
            self.assertEqual(third["read_ack_result"], "read_acked")
            self.assertEqual(gateway.peer_tops_calls, 2)
            self.assertEqual(
                [(row[0], row[2]) for row in gateway.read_batches[-1]],
                [(CHAT_IDS[0], 45), (CHAT_IDS[1], 60)])

    async def test_chat_extended_after_the_days_read_ack_is_marked_same_window(self):
        """Набор чатов входит в ключ дня пометки.

        Ревью суточного режима 13.09.2026. Ключ из одних source_id и
        digest_date считал бы день закрытым и после расширения: чат, принятый
        и активированный extension baseline в том же окне, остался бы с
        непрочитанным до следующего утра."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.tops = {CHAT_IDS[0]: 41, CHAT_IDS[1]: 57}
            transport = FakeTransport(paths, self._gate("2026-08-04T05:10:00Z"))
            collector = collector_for(paths, gateway, transport)

            first = await collector.run_once()
            self.assertEqual(first["read_ack_result"], "read_acked")
            self.assertEqual(
                [row[0] for row in gateway.read_batches[-1]], CHAT_IDS)

            # Чат принят расширением после утренней пометки, в том же окне.
            order = seed_pending_extension(paths)
            extension_gateway(gateway, order)
            gateway.tops = {CHAT_IDS[0]: 41, CHAT_IDS[1]: 57, NEW_CHAT_ID: 4242}
            transport.value = extended_gate(
                server_time="2026-08-04T05:15:00Z", **self.WINDOW)
            transport.expected_chat_ids = order

            second = await collector.run_once()

            self.assertEqual(
                [row["kind"] for row in transport.monitor_uploads],
                ["extension_baseline"])
            self.assertEqual(second["read_ack_result"], "read_acked")
            self.assertEqual(len(gateway.read_batches), 2)
            # Уже помеченные чаты не помечаются заново: вершины не сдвинулись.
            self.assertEqual(
                [(row[0], row[2]) for row in gateway.read_batches[-1]],
                [(NEW_CHAT_ID, 4242)])
            state = read_json(paths.watch_state)
            self.assertEqual(
                {row["chat_id"]: row["read_acked_through_message_id"]
                 for row in state["chats"]},
                {CHAT_IDS[0]: 41, CHAT_IDS[1]: 57, NEW_CHAT_ID: 4242})

            # Для расширенного набора день теперь закрыт.
            transport.value["server_time"] = "2026-08-04T05:20:00Z"
            self.assertEqual((await collector.run_once())["last_result"], "idle")
            self.assertEqual(gateway.peer_tops_calls, 2)

    async def test_restart_inside_the_window_repeats_the_read_ack_once(self):
        """Метка «сделано» живёт в памяти: рестарт в окне даёт один повтор,
        и он ничего не помечает заново, если вершины не сдвинулись."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.tops = {CHAT_IDS[0]: 41, CHAT_IDS[1]: 57}
            transport = FakeTransport(paths, self._gate("2026-08-04T05:10:00Z"))
            await collector_for(paths, gateway, transport).run_once()
            restarted = collector_for(paths, gateway, transport)

            result = await restarted.run_once()

            self.assertEqual(result["read_ack_result"], "read_acked")
            self.assertEqual(gateway.peer_tops_calls, 2)
            self.assertEqual(len(gateway.read_batches), 1)
            self.assertEqual(
                (await restarted.run_once())["last_result"], "idle")

    async def test_partial_read_ack_repeats_on_the_next_tick_until_confirmed(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.tops = {CHAT_IDS[0]: 41, CHAT_IDS[1]: 57}
            gateway.read_failures = [CHAT_IDS[0]]
            transport = FakeTransport(paths, self._gate("2026-08-04T05:10:00Z"))
            collector = collector_for(paths, gateway, transport)

            first = await collector.run_once()
            self.assertEqual(first["read_ack_result"], "read_ack_partial")
            self.assertEqual(first["failed_chat_count"], 1)

            gateway.read_failures = []
            transport.value = self._gate("2026-08-04T05:15:00Z")
            second = await collector.run_once()
            self.assertEqual(second["read_ack_result"], "read_acked")
            self.assertEqual(gateway.peer_tops_calls, 2)
            self.assertEqual(
                [row[0] for row in gateway.read_batches[-1]], [CHAT_IDS[0]])

            transport.value = self._gate("2026-08-04T05:20:00Z")
            self.assertEqual((await collector.run_once())["last_result"], "idle")
            self.assertEqual(gateway.peer_tops_calls, 2)

    async def test_unconfirmed_topics_retry_without_new_messages_or_peer_replay(self):
        for restart in (False, True):
            with self.subTest(restart=restart), tempfile.TemporaryDirectory() as temporary:
                paths = make_paths(Path(temporary))
                seed_locked(paths, watch_phase="active")
                gateway = FakeGateway(paths)
                a, b = CHAT_IDS
                gateway.tops = {a: 41, b: 20}
                gateway.topic_failures = [a]
                transport = FakeTransport(paths, self._gate("2026-08-04T05:10:00Z"))
                collector = collector_for(paths, gateway, transport)
                first = await collector.run_once()
                self.assertEqual(first["read_ack_result"], "read_ack_partial")
                self.assertEqual(first["failed_chat_count"], 1)
                self.assertEqual(read_json(paths.watch_state)["chats"][0][
                    "read_acked_through_message_id"], 41)
                self.assertEqual(gateway.topic_batches, [[(a, 41), (b, 20)]])
                if restart:
                    collector = collector_for(paths, gateway, transport)
                gateway.topic_failures = []
                transport.value = self._gate("2026-08-04T05:15:00Z")
                self.assertEqual((await collector.run_once())["read_ack_result"], "read_acked")
                self.assertEqual(gateway.topic_batches[1], (
                    [(a, 41), (b, 20)] if restart else [(a, 41)]))
                self.assertEqual(gateway.read_batches, [[(a, PEERS[0], 41)]])
                self.assertEqual((await collector.run_once())["last_result"], "idle")

    async def test_legacy_checkpoint_rechecks_real_gateway_and_only_retries_stale_topic(self):
        from test_telegram_gateway import FakeForumTopic, ForumClient

        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            original = paths.watch_state.read_bytes()
            client = ForumClient([FakeForumTopic(1, 1, top=8), FakeForumTopic(7, 1, top=9)])
            client.stuck.add(1)
            client.page_size = 1
            gateway = FakeGateway(paths)
            gateway.tops[CHAT_IDS[1]] = 0
            telegram = TelethonGateway(1, "a" * 32, {
                "proxy_type": "socks5", "addr": "127.0.0.1", "port": 7891, "rdns": True})
            telegram._client = lambda _: client
            gateway.acknowledge_reads = telegram.acknowledge_reads
            transport = FakeTransport(paths, self._gate("2026-08-04T05:10:00Z"))
            collector = collector_for(paths, gateway, transport)
            first = await collector.run_once()
            self.assertEqual(first["read_ack_result"], "read_ack_partial")
            self.assertEqual(first["failed_chat_count"], 1)
            client.stuck.clear()
            transport.value = self._gate("2026-08-04T05:15:00Z")
            self.assertEqual((await collector.run_once())["read_ack_result"], "read_acked")
            self.assertEqual([(peer.channel_id, topic, limit)
                              for peer, topic, limit in client.topic_reads],
                             [(124, 1, 10), (124, 1, 10), (124, 7, 10), (124, 1, 10)])
            self.assertEqual(client.read_ack_calls, [])
            self.assertEqual(paths.watch_state.read_bytes(), original)
            self.assertEqual([row.unread_count for row in client.topics], [0, 0])

    async def test_topic_failure_at_activation_does_not_start_background_retries(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="activation_requested")
            gateway = FakeGateway(paths)
            gateway.topic_failures = [CHAT_IDS[0]]
            transport = FakeTransport(paths, self._gate(
                "2026-08-04T01:10:00Z", baseline_required=True))
            collector = collector_for(paths, gateway, transport)
            first = await collector.run_once()
            self.assertEqual(first["failed_chat_count"], 1)
            self.assertEqual(first["read_ack_result"], "read_ack_partial")
            self.assertEqual(read_json(paths.watch_state)["phase"], "active")
            idle = await collector.run_once()
            self.assertEqual(idle["last_result"], "idle")
            self.assertEqual(idle["read_ack_result"], "read_ack_partial")
            self.assertEqual(len(gateway.topic_batches), 1)
            gateway.topic_failures = []
            transport.value["server_time"] = "2026-08-04T05:10:00Z"
            self.assertEqual((await collector.run_once())["read_ack_result"], "read_acked")
            self.assertEqual(gateway.topic_batches[1], [(CHAT_IDS[0], 10)])
            self.assertEqual(len(gateway.read_batches), 1)

    async def test_bad_topic_partition_cannot_commit_peer_progress(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.tops[CHAT_IDS[0]] = 41
            gateway.topic_failures = [-999]
            transport = FakeTransport(paths, self._gate("2026-08-04T05:10:00Z"))
            result = await collector_for(paths, gateway, transport).run_once()
            self.assertEqual(result["read_ack_result"], "error")
            self.assertEqual(read_json(paths.watch_state)["chats"][0][
                "read_acked_through_message_id"], 10)

    async def test_active_phase_never_uploads_mentions(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")

            class NoMentionGateway(FakeGateway):
                async def snapshot_and_scan_mentions(self, *_args):
                    raise AssertionError("mention scan must never run")

            gateway = NoMentionGateway(paths)
            transport = FakeTransport(paths, self._gate(
                "2026-08-04T05:10:00Z", digest_due=True))
            collector = collector_for(paths, gateway, transport)
            for minute, due in ((10, True), (15, False), (20, False)):
                gateway.tops = {CHAT_IDS[0]: 40 + minute, CHAT_IDS[1]: 60 + minute}
                transport.value["server_time"] = f"2026-08-04T05:{minute}:00Z"
                transport.value["digest"]["due"] = due
                await collector.run_once()
            transport.value["server_time"] = "2026-08-04T12:00:00Z"
            await collector.run_once()

            self.assertEqual(transport.monitor_uploads, [])
            self.assertFalse(paths.monitor_pending.exists())

    async def test_undelivered_legacy_mentions_are_discarded_not_uploaded(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            outside = self._gate("2026-08-04T12:00:00Z")
            payload = legacy_mentions_payload(outside, 0, 16)
            atomic_write_bytes(
                paths.monitor_pending, canonical_monitor_bytes(payload), 0o600)
            before = read_json(paths.watch_state)
            gateway = FakeGateway(paths)
            transport = FakeTransport(paths, outside)

            result = await collector_for(paths, gateway, transport).run_once()

            self.assertEqual(result["last_result"], "monitor_service_done")
            self.assertEqual(transport.monitor_uploads, [])
            self.assertFalse(paths.monitor_pending.exists())
            self.assertEqual(read_json(paths.watch_state), before)

    async def test_legacy_mentions_already_accepted_are_only_reconciled(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            outside = self._gate("2026-08-04T12:00:00Z")
            payload = legacy_mentions_payload(outside, 0, 16)
            atomic_write_bytes(
                paths.monitor_pending, canonical_monitor_bytes(payload), 0o600)
            accepted = self._gate(
                "2026-08-04T12:00:00Z", monitor_sequence=3,
                monitor_previous=payload["content_sha256"],
                monitor_cursors={CHAT_IDS[0]: 16, CHAT_IDS[1]: 20})
            transport = FakeTransport(paths, accepted)

            result = await collector_for(
                paths, FakeGateway(paths), transport).run_once()

            self.assertEqual(result["last_result"], "monitor_service_done")
            self.assertEqual(transport.monitor_uploads, [])
            self.assertFalse(paths.monitor_pending.exists())
            state = read_json(paths.watch_state)
            self.assertEqual(state["monitor_sequence"], 2)
            self.assertEqual(state["chats"][0]["scan_through_message_id"], 16)

    async def test_activation_and_extension_do_not_wait_for_the_window(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="activation_requested")
            gateway = FakeGateway(paths)
            transport = FakeTransport(paths, self._gate(
                "2026-08-04T12:00:00Z", baseline_required=True))
            digest_calls = []
            result = await collector_for(
                paths, gateway, transport, digest_calls).run_once()

            self.assertEqual(result["last_result"], "monitor_service_done")
            self.assertEqual(result["read_ack_result"], "read_acked")
            self.assertEqual(
                [row["kind"] for row in transport.monitor_uploads], ["baseline"])
            self.assertEqual(len(gateway.read_batches), 1)
            self.assertEqual(read_json(paths.watch_state)["phase"], "active")
            self.assertEqual(digest_calls, [])
            self.assertEqual(gateway.peer_tops_calls, 0)

        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            order = seed_pending_extension(paths)
            gateway = extension_gateway(FakeGateway(paths), order)
            transport = FakeTransport(
                paths, extended_gate(server_time="2026-08-04T12:00:00Z",
                                     **self.WINDOW))
            transport.expected_chat_ids = order

            result = await collector_for(paths, gateway, transport).run_once()

            self.assertEqual(result["last_result"], "monitor_service_done")
            self.assertIsNone(result["read_ack_result"])
            self.assertEqual(
                [row["kind"] for row in transport.monitor_uploads],
                ["extension_baseline"])
            self.assertNotIn(
                "pending_extension_chat_ids", read_json(paths.watch_state))
            self.assertEqual(gateway.peer_tops_calls, 0)

    async def test_stall_is_counted_only_on_ticks_that_touched_telegram(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.top_failures = list(CHAT_IDS)
            transport = FakeTransport(paths, self._gate("2026-08-04T05:10:00Z"))
            collector = collector_for(paths, gateway, transport)

            await collector.run_once()
            self.assertEqual(collector._telegram_stall_ticks, 1)

            # Вне окна Telegram не трогается: ни провала, ни успеха.
            transport.value = self._gate("2026-08-04T12:00:00Z")
            self.assertEqual((await collector.run_once())["last_result"], "idle")
            self.assertEqual(collector._telegram_stall_ticks, 1)

            # Отказ на пустом тике (gate) тоже не про маршрут Telegram.
            transport.value = {"broken": True}
            self.assertEqual((await collector.run_once())["last_result"], "error")
            self.assertEqual(collector._telegram_stall_ticks, 1)

            # Gate ОТВЕТИЛ, но цепочка monitor прыгнула: отказ после gate,
            # а Telegram не трогали. Правило «любое исключение после gate»
            # засчитало бы его — этот шаг их и различает.
            transport.value = self._gate(
                "2026-08-04T12:00:00Z", monitor_sequence=99,
                monitor_previous="c" * 64)
            jumped = await collector.run_once()
            self.assertEqual(jumped["last_error_type"], "ReceiverChainError")
            self.assertEqual(collector._telegram_stall_ticks, 1)

            transport.value = self._gate("2026-08-04T05:15:00Z")
            await collector.run_once()
            self.assertEqual(collector._telegram_stall_ticks, 2)

            gateway.top_failures = []
            transport.value = self._gate("2026-08-04T05:20:00Z")
            await collector.run_once()
            self.assertEqual(collector._telegram_stall_ticks, 0)

    async def test_three_failed_window_ticks_reresolve_within_fifteen_minutes(self):
        """Такт 300 с и порог в три тика: самолечение VPN начинается через
        два интервала после первого провала — около 10 минут, в пределах
        15 и задолго до конца окна."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            atomic_write_json(
                paths.vpn_node_origin, {"hostname": "vpn.example.com"}, 0o600)
            gateway = FakeGateway(paths)

            async def dead_route(*_args, **_kwargs):
                raise ConnectionError("Connection to Telegram failed")

            gateway.snapshot_peer_tops = dead_route
            start = datetime(2026, 8, 4, 5, 0, tzinfo=timezone.utc)
            transport = FakeTransport(paths, self._gate("2026-08-04T05:00:00Z"))
            clock = [10_000.0]
            collector = collector_for(paths, gateway, transport)
            collector.monotonic = lambda: clock[0]
            collector.node_resolver = lambda nodes: [
                dict(nodes[0], server="9.9.9.9")]

            async def probe(*_args):
                return True

            collector.telegram_probe_function = probe
            first_failure = clock[0]
            ticks = collector_module.VPN_STALL_TICKS_BEFORE_RERESOLVE
            for index in range(ticks):
                moment = start + timedelta(seconds=SCHEDULER_TICK_S * index)
                transport.value["server_time"] = moment.strftime(
                    "%Y-%m-%dT%H:%M:%SZ")
                clock[0] = first_failure + SCHEDULER_TICK_S * index
                if index < ticks - 1:
                    await collector.run_once()
                    self.assertIsNone(collector._vpn_repair_task)
            await collector.run_once()

            self.assertIsNotNone(collector._vpn_repair_task)
            self.assertLessEqual(clock[0] - first_failure, 15 * 60)
            self.assertGreaterEqual(clock[0] - first_failure, 10 * 60)
            await collector._vpn_repair_task
            self.assertEqual(read_json(paths.vpn_active_node)["server"], "9.9.9.9")


class TestBugStallWithLiveTelegram20260913(unittest.IsolatedAsyncioTestCase):
    """Сбой рядом с Telegram не должен гасить живой маршрут.

    Ревью суточного режима 13.09.2026. Раньше поминутный скан упоминаний шёл
    первым в каждом тике и своим успехом обнулял счётчик stall до выпуска.
    Без скана любой отказ выпуска и любой ReceiverChainError на тике, где
    поднимали VPN, засчитывались как stall без сброса: три подряд сбоя
    OpenRouter, туннеля, выгрузки или цепочки запускали перерезолв VPN при
    исправном Telegram. Stall — это тик, где Telegram-операции были и не
    ответила ни одна."""

    @staticmethod
    def _gate(server_time, **kwargs):
        return gate(server_time=server_time,
                    **TestBugOnlinePresence20260913.WINDOW, **kwargs)

    @staticmethod
    def _self_healing(collector, paths, clock):
        """Самолечение VPN взведено: имя хоста известно, адрес сменился.

        Такт идёт по подменённым monotonic-часам, иначе повторная попытка
        выпуска упёрлась бы в пятиминутный digest_cooldown и не дошла бы до
        Telegram."""
        atomic_write_json(
            paths.vpn_node_origin, {"hostname": "vpn.example.com"}, 0o600)
        collector.monotonic = lambda: clock[0]
        collector.node_resolver = lambda nodes: [
            dict(nodes[0], server="9.9.9.9")]

        async def probe(*_args):
            return True

        collector.telegram_probe_function = probe

    def _tick(self, transport, clock, index):
        moment = datetime(2026, 8, 4, 5, 10, tzinfo=timezone.utc) + timedelta(
            seconds=SCHEDULER_TICK_S * index)
        transport.value["server_time"] = moment.strftime("%Y-%m-%dT%H:%M:%SZ")
        clock[0] = 10_000.0 + SCHEDULER_TICK_S * index

    async def test_digest_failure_with_answering_telegram_is_not_a_stall(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.tops = {CHAT_IDS[0]: 41, CHAT_IDS[1]: 57}
            transport = FakeTransport(
                paths, self._gate("2026-08-04T05:10:00Z", digest_due=True))
            collector = collector_for(paths, gateway, transport)
            clock = [10_000.0]
            self._self_healing(collector, paths, clock)
            refused = []

            async def failing_digest(*_args):
                refused.append(True)
                raise RuntimeError("OpenRouter refused")

            collector.digest_function = failing_digest

            for index in range(collector_module.VPN_STALL_TICKS_BEFORE_RERESOLVE):
                self._tick(transport, clock, index)
                result = await collector.run_once()
                self.assertEqual(result["last_result"], "error")
                self.assertEqual(result["last_error_type"], "RuntimeError")
                self.assertEqual(collector._telegram_stall_ticks, 0)

            # Выпуск каждый тик доходил до модели, то есть через Telegram.
            self.assertEqual(
                len(refused), collector_module.VPN_STALL_TICKS_BEFORE_RERESOLVE)
            self.assertEqual(result["read_ack_result"], "read_acked")
            self.assertEqual(len(gateway.read_batches), 1)
            self.assertIsNone(collector._vpn_repair_task)
            self.assertEqual(read_json(paths.vpn_active_node), VPN_NODE)

    async def test_receiver_chain_error_after_gate_leaves_the_counter_alone(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            transport = FakeTransport(paths, self._gate(
                "2026-08-04T05:10:00Z", digest_due=True, digest_sequence=2,
                digest_previous="a" * 64))
            runtime = FakeVPNRuntime(paths.private_dir)
            collector = collector_for(paths, gateway, transport, runtime=runtime)
            constructed = TestBugOnlinePresence20260913._counting(
                collector, gateway)
            collector._telegram_stall_ticks = 2

            result = await collector.run_once()

            self.assertEqual(result["last_error_type"], "ReceiverChainError")
            # Тик честно шёл к Telegram — VPN поднят, gateway создан, — но ни
            # одной Telegram-операции не случилось: счётчик не растёт и не
            # обнуляется.
            self.assertEqual(len(runtime.starts), 1)
            self.assertEqual(len(constructed), 1)
            self.assertEqual(gateway.boundary_calls, [])
            self.assertEqual(gateway.peer_tops_calls, 0)
            self.assertEqual(collector._telegram_stall_ticks, 2)

    async def test_dead_telegram_for_every_operation_reresolves_on_third_tick(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")

            class DeadRouteGateway(FakeGateway):
                async def snapshot_peer_tops(self, *_args):
                    raise ConnectionError("Connection to Telegram failed")

                async def acknowledge_reads(self, *_args, **_kwargs):
                    raise ConnectionError("Connection to Telegram failed")

                async def boundary_cursor(self, *_args):
                    raise ConnectionError("Connection to Telegram failed")

                async def fetch(self, *_args, **_kwargs):
                    raise ConnectionError("Connection to Telegram failed")

            transport = FakeTransport(
                paths, self._gate("2026-08-04T05:10:00Z", digest_due=True))
            collector = collector_for(paths, DeadRouteGateway(paths), transport)
            clock = [10_000.0]
            self._self_healing(collector, paths, clock)
            ticks = collector_module.VPN_STALL_TICKS_BEFORE_RERESOLVE

            for index in range(ticks):
                self._tick(transport, clock, index)
                result = await collector.run_once()
                self.assertEqual(result["last_error_type"], "ConnectionError")
                self.assertEqual(result["read_ack_error_type"], "ConnectionError")
                if index < ticks - 1:
                    self.assertEqual(collector._telegram_stall_ticks, index + 1)
                    self.assertIsNone(collector._vpn_repair_task)

            self.assertIsNotNone(collector._vpn_repair_task)
            await collector._vpn_repair_task
            self.assertEqual(read_json(paths.vpn_active_node)["server"], "9.9.9.9")


class TestBugEndlessPartialReadAck20260913(unittest.IsolatedAsyncioTestCase):
    """Стабильно падающий чат не должен держать Telegram открытым всё окно.

    Ревью суточного режима 13.09.2026. День пометки закрывался только
    полностью подтверждённым, поэтому чат с протухшим access_hash или вечно
    отклоняемым read-ACK заставлял КАЖДЫЙ тик окна 08:00–09:45 — 22 тика —
    поднимать клиента и идти в Telegram. Это ровно тот «в сети», против
    которого суточный режим и делался. Попыток за день теперь не больше
    трёх, дальше до следующей даты выпуска тики пустые."""

    async def test_always_failing_peer_gets_three_attempts_then_idle(self):
        start = datetime(2026, 8, 4, 5, 0, tzinfo=timezone.utc)
        end = datetime(2026, 8, 4, 6, 45, tzinfo=timezone.utc)
        ticks = int((end - start).total_seconds()) // SCHEDULER_TICK_S + 1
        self.assertEqual(ticks, 22)
        for failing in ("top", "read"):
            with self.subTest(failing=failing), \
                    tempfile.TemporaryDirectory() as temporary:
                paths = make_paths(Path(temporary))
                seed_locked(paths, watch_phase="active")
                gateway = FakeGateway(paths)
                gateway.tops = {CHAT_IDS[0]: 41, CHAT_IDS[1]: 57}
                if failing == "top":
                    gateway.top_failures = [CHAT_IDS[0]]
                else:
                    gateway.read_failures = [CHAT_IDS[0]]
                transport = FakeTransport(paths, gate(
                    server_time="2026-08-04T05:00:00Z", digest_due=True,
                    **TestBugOnlinePresence20260913.WINDOW))
                collector = collector_for(paths, gateway, transport)
                constructed = TestBugOnlinePresence20260913._counting(
                    collector, gateway)

                results = []
                for index in range(ticks):
                    moment = start + timedelta(seconds=SCHEDULER_TICK_S * index)
                    transport.value["server_time"] = moment.strftime(
                        "%Y-%m-%dT%H:%M:%SZ")
                    results.append(await collector.run_once())

                limit = collector_module.MORNING_READ_ACK_MAX_ATTEMPTS
                self.assertEqual(limit, 3)
                self.assertEqual(results[0]["last_result"], "uploaded_digest")
                self.assertEqual(len(transport.digest_uploads), 1)
                self.assertEqual(gateway.peer_tops_calls, limit)
                self.assertEqual(len(constructed), limit)
                self.assertEqual(
                    [row["read_ack_result"] for row in results[:limit]],
                    ["read_ack_partial"] * limit)
                self.assertEqual(
                    {row["last_result"] for row in results[limit:]}, {"idle"})
                # Исход дня остаётся виден на пустых тиках.
                self.assertEqual(results[-1]["read_ack_result"], "read_ack_partial")

                # Лимит — на дату выпуска: следующий день снова получает
                # свои три попытки, а не наследует исчерпанные.
                settings = read_json(paths.settings)
                settings["consent"]["expires_at"] = "2026-08-06T00:00:00Z"
                atomic_write_json(paths.settings, settings)
                transport.value = gate(
                    server_time="2026-08-05T05:00:00Z", digest_date="2026-08-05",
                    prepare_not_before="2026-08-05T08:00:00+03:00",
                    accept_until="2026-08-05T09:45:00+03:00",
                    digest_sequence=2,
                    digest_previous=transport.digest_uploads[0]["content_sha256"],
                    digest_cursors={CHAT_IDS[0]: 1, CHAT_IDS[1]: 1})
                for minute in (0, 5, 10, 15):
                    transport.value["server_time"] = f"2026-08-05T05:{minute:02d}:00Z"
                    last = await collector.run_once()
                self.assertEqual(gateway.peer_tops_calls, 2 * limit)
                self.assertEqual(last["last_result"], "idle")

    async def test_every_peer_failing_on_a_live_connection_is_still_capped(self):
        """Отказ всех чатов при живом соединении не должен открывать все 22 тика.

        Повторное ревью 13.09.2026. Тик, где Telegram не ответил ни на одну
        операцию, попытку не тратит — ради ночной ротации. Но FLOOD_WAIT на
        весь аккаунт или CHANNEL_PRIVATE у каждого чата выглядят отсюда так
        же: пачка вернулась штатно, успешных чатов нет. Без отдельного
        потолка тиков такой день снова шёл в Telegram каждые пять минут."""
        start = datetime(2026, 8, 4, 5, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.tops = {CHAT_IDS[0]: 41, CHAT_IDS[1]: 57}
            gateway.top_failures = list(CHAT_IDS)
            transport = FakeTransport(paths, gate(
                server_time="2026-08-04T05:00:00Z", digest_due=True,
                **TestBugOnlinePresence20260913.WINDOW))
            collector = collector_for(paths, gateway, transport)

            results = []
            for index in range(22):
                moment = start + timedelta(seconds=SCHEDULER_TICK_S * index)
                transport.value["server_time"] = moment.strftime("%Y-%m-%dT%H:%M:%SZ")
                results.append(await collector.run_once())

            ceiling = collector_module.MORNING_READ_ACK_MAX_TICKS
            self.assertEqual(ceiling, 9)
            self.assertEqual(results[0]["last_result"], "uploaded_digest")
            self.assertEqual(gateway.peer_tops_calls, ceiling)
            self.assertEqual(
                {row["last_result"] for row in results[ceiling:]}, {"idle"})
            self.assertEqual(results[-1]["read_ack_result"], "read_ack_partial")

    async def test_dead_route_ticks_do_not_spend_read_ack_attempts(self):
        """Утро после ночной ротации узла не должно терять пометку за день.

        Ревью доков 13.09.2026. Ротация в 01:00 UTC — каждую ночь, и первые
        тики окна идут по протухшему адресу. Если каждый такой тик тратил
        попытку, три мёртвых тика до перерезолва исчерпывали лимит, и после
        переезда пометка за день уже не шла. Мёртвый тик Telegram не
        достигает и «в сети» не держит — попытку он тратить не должен."""

        class DeadRouteGateway(FakeGateway):
            dead = True

            def _check_route(self):
                if self.dead:
                    raise ConnectionError("route is dead")

            async def snapshot_peer_tops(self, *args):
                self._check_route()
                return await super().snapshot_peer_tops(*args)

            async def acknowledge_reads(self, *args, **kwargs):
                self._check_route()
                return await super().acknowledge_reads(*args, **kwargs)

            async def boundary_cursor(self, *args):
                self._check_route()
                return await super().boundary_cursor(*args)

            async def fetch(self, *args, **kwargs):
                self._check_route()
                return await super().fetch(*args, **kwargs)

        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = DeadRouteGateway(paths)
            gateway.tops = {CHAT_IDS[0]: 41, CHAT_IDS[1]: 57}
            transport = FakeTransport(paths, gate(
                server_time="2026-08-04T05:00:00Z", digest_due=True,
                **TestBugOnlinePresence20260913.WINDOW))
            collector = collector_for(paths, gateway, transport)
            # Такт по подменённым monotonic-часам: иначе повтор выпуска
            # упёрся бы в пятиминутный digest_cooldown.
            clock = [1000.0]
            collector.monotonic = lambda: clock[0]
            limit = collector_module.MORNING_READ_ACK_MAX_ATTEMPTS
            start = datetime(2026, 8, 4, 5, 0, tzinfo=timezone.utc)

            def tick(index):
                clock[0] = 1000.0 + (SCHEDULER_TICK_S + 30) * index
                moment = start + timedelta(seconds=SCHEDULER_TICK_S * index)
                transport.value["server_time"] = moment.strftime("%Y-%m-%dT%H:%M:%SZ")

            for index in range(limit + 1):
                tick(index)
                dead = await collector.run_once()
                self.assertEqual(dead["read_ack_result"], "error")
            self.assertEqual(gateway.read_batches, [])
            key = collector._read_ack_key(transport.value, SOURCE_ID, CHAT_IDS)
            self.assertEqual(collector._read_ack_attempts, (key, 0, limit + 1))

            gateway.dead = False
            tick(limit + 1)
            alive = await collector.run_once()

            self.assertEqual(alive["last_result"], "uploaded_digest")
            self.assertEqual(alive["read_ack_result"], "read_acked")
            self.assertEqual(
                sorted(chat_id for batch in gateway.read_batches
                       for chat_id, _peer, _max_id in batch),
                sorted(CHAT_IDS))

    async def test_reset_and_manual_revocation_forget_the_days_read_ack(self):
        """Исход пометки и счётчик попыток принадлежат прежней эпохе.

        Как счётчик stall и cooldown авторезолва рядом с ними. Пережив factory
        reset или подтверждение ручного отзыва, read_ack_* показали бы
        следующей конфигурации чужой исход в интерфейсе, а метка «сделано» и
        исчерпанный лимит в памяти пережили бы эпоху, к которой относятся."""
        exits = {
            "revoke_and_reset": lambda collector: collector.revoke_and_reset(),
            "acknowledge_manual_revocation":
                lambda collector: collector.acknowledge_manual_revocation(),
        }
        for name, finish in exits.items():
            with self.subTest(exit=name), \
                    tempfile.TemporaryDirectory() as temporary:
                paths = make_paths(Path(temporary))
                seed_locked(paths, watch_phase="active")

                # Вершины Telegram отдаёт, отказывает сама пометка: попытку
                # тратит только тик, где Telegram ответил хоть на что-то.
                class BrokenReadGateway(FakeGateway):
                    async def acknowledge_reads(self, *_args, **_kwargs):
                        raise ConnectionError("Telegram refused")

                gateway = BrokenReadGateway(paths)
                gateway.tops = {CHAT_IDS[0]: 41, CHAT_IDS[1]: 57}
                transport = FakeTransport(paths, gate(
                    server_time="2026-08-04T05:10:00Z",
                    **TestBugOnlinePresence20260913.WINDOW))
                collector = collector_for(paths, gateway, transport)
                limit = collector_module.MORNING_READ_ACK_MAX_ATTEMPTS
                for minute in range(10, 10 + 5 * limit, 5):
                    transport.value["server_time"] = f"2026-08-04T05:{minute}:00Z"
                    status = await collector.run_once()
                self.assertEqual(status["read_ack_result"], "error")
                self.assertEqual(status["read_ack_error_type"], "ConnectionError")
                key = collector._read_ack_key(
                    transport.value, SOURCE_ID, CHAT_IDS)
                self.assertEqual(collector._read_ack_done, key)
                self.assertEqual(collector._read_ack_attempts, (key, limit, limit))

                if name == "acknowledge_manual_revocation":
                    atomic_write_json(paths.revocation_warning, {
                        "schema": "sunny.personal-chats.revocation-warning.v1",
                        "warning": "TelegramLogoutUnconfirmed",
                        "created_at": "2026-08-04T05:30:00Z",
                    })
                result = await finish(collector)

                self.assertIn(
                    result["last_result"],
                    {"reset", "manual_revocation_acknowledged"})
                self.assertIsNone(result["read_ack_result"])
                self.assertIsNone(result["read_ack_error_type"])
                on_disk = read_json(paths.status)
                self.assertIsNone(on_disk["read_ack_result"])
                self.assertIsNone(on_disk["read_ack_error_type"])
                self.assertIsNone(collector._read_ack_done)
                self.assertIsNone(collector._read_ack_attempts)


class TestBugDigestFailureDiagnostics20261002(unittest.IsolatedAsyncioTestCase):
    """Отказ выпуска обязан остаться видимым до вечера.

    02.10.2026 выпуск не собрался 13 попыток подряд, статус показывал одно
    `OpenRouterError`, а к моменту, когда пришёл `missing_daily_digest`,
    остаток суток уже затирал тиками `idle` даже его. Здесь последний отказ
    выпуска несёт код и служебные поля и переживает пустые тики, а журнал
    прогонов получает метку `код:уточнение`, не ломая схлопывание."""

    async def _fail(self, paths, exc):
        async def failing_digest(*_args):
            raise exc

        collector = collector_for(
            paths, FakeGateway(paths), FakeTransport(paths, gate(digest_due=True)))
        collector.digest_function = failing_digest
        return collector, await collector.run_once()

    async def test_failure_detail_reaches_status_and_survives_idle_ticks(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            collector, result = await self._fail(paths, OpenRouterError(
                "did not finish", "finish_reason", finish_reason="length",
                completion_tokens=32768, generation_id="gen-abc"))

            self.assertEqual(result["last_error_type"], "OpenRouterError")
            self.assertEqual(result["last_digest_failure"], {
                "at": NOW.isoformat(), "error_type": "OpenRouterError",
                "code": "finish_reason", "finish_reason": "length",
                "completion_tokens": 32768, "generation_id": "gen-abc"})
            self.assertEqual(result["recent_runs"][-1]["error_detail"],
                             "finish_reason:length")
            self.assertNotIn("last_error_detail", result)

            idle = collector._write_status(
                last_run_at=NOW.isoformat(), last_result="idle",
                last_error_type=None)
            self.assertIsNone(idle["last_error_type"])
            self.assertEqual(idle["last_digest_failure"],
                             result["last_digest_failure"])
            self.assertIsNone(idle["recent_runs"][-1]["error_detail"])
            reread = await collector_for(
                paths, FakeGateway(paths), FakeTransport(paths, gate())
            ).public_status()
            self.assertEqual(reread["last_digest_failure"],
                             result["last_digest_failure"])

    async def test_identical_failures_with_different_generations_collapse(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            collector = collector_for(
                paths, FakeGateway(paths), FakeTransport(paths, gate()))
            for index in range(3):
                collector._write_status(
                    last_run_at=NOW.isoformat(), last_result="error",
                    last_error_type="OpenRouterError",
                    last_error_detail="structure_invalid:top_fields",
                    last_digest_failure={"error_type": "OpenRouterError",
                                         "generation_id": f"gen-{index}"})
            status = collector._write_status(
                last_run_at=NOW.isoformat(), last_result="error",
                last_error_type="OpenRouterError",
                last_error_detail="http_error:402")
            errors = [row for row in status["recent_runs"]
                      if row["result"] == "error"]
            self.assertEqual([row.get("repeated") for row in errors], [3, None])
            self.assertEqual(errors[-1]["error_detail"], "http_error:402")

    async def test_reset_and_manual_revocation_drop_previous_failure(self):
        """Отказ принадлежит прежней конфигурации, как и журнал (ревью
        02.10.2026): иначе следующий владелец видел бы id генерации и
        провайдера чужого ключа OpenRouter."""
        exits = {
            "revoke_and_reset": lambda collector: collector.revoke_and_reset(),
            "acknowledge_manual_revocation":
                lambda collector: collector.acknowledge_manual_revocation(),
        }
        for name, finish in exits.items():
            with self.subTest(exit=name), \
                    tempfile.TemporaryDirectory() as temporary:
                paths = make_paths(Path(temporary))
                seed_locked(paths, watch_phase="active")
                collector, failed = await self._fail(paths, OpenRouterError(
                    "http", "http_error", http_status=402,
                    generation_id="gen-old"))
                self.assertIsNotNone(failed["last_digest_failure"])
                if name == "acknowledge_manual_revocation":
                    atomic_write_json(paths.revocation_warning, {
                        "schema": "sunny.personal-chats.revocation-warning.v1",
                        "warning": "TelegramLogoutUnconfirmed",
                        "created_at": "2026-08-04T05:30:00Z",
                    })
                result = await finish(collector)
                self.assertIsNone(result["last_digest_failure"])
                self.assertIsNone(read_json(paths.status)["last_digest_failure"])
                later = collector._write_status(last_result="idle",
                                                last_error_type=None)
                self.assertIsNone(later["last_digest_failure"])

    async def test_non_openrouter_failure_is_recorded_without_code(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            _collector, result = await self._fail(
                paths, RuntimeError("Telegram digest cursor moved backwards"))
            self.assertEqual(result["last_digest_failure"], {
                "at": NOW.isoformat(), "error_type": "RuntimeError"})
            self.assertIsNone(result["recent_runs"][-1]["error_detail"])


class TestBugOpusRefusalFallback20261003(unittest.IsolatedAsyncioTestCase):
    """Выпуск запасной модели уходит с её id и пометкой в начале.

    02–03.10.2026 Opus 5.5 отказывался пересказывать переписку; запасная
    GLM-5.3 собирает выпуск, и Иван должен видеть, что пересказ сделала не
    обычная модель. В выгрузку — фактическая модель, иначе учёт расходов
    приписал бы GLM-вызов Opus."""

    async def test_fallback_digest_is_uploaded_with_its_model_and_note(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            transport = FakeTransport(paths, gate(digest_due=True))
            collector = collector_for(paths, FakeGateway(paths), transport)

            async def fallback_digest(*_args):
                return DigestText("Общий дайджест", {
                    "prompt_tokens": 100, "completion_tokens": 20,
                    "reasoning_tokens": None, "cost": 0.01,
                    "upstream_cost": 0.01},
                    model=FALLBACK_MODEL, fallback_after_refusal=True)

            collector.digest_function = fallback_digest
            result = await collector.run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            payload = transport.digest_uploads[-1]
            self.assertEqual(payload["model"], "z-ai/glm-5.3")
            self.assertTrue(payload["digest"].startswith(
                "[выпуск собран запасной моделью GLM-5.3:"))
            self.assertIn("Общий дайджест", payload["digest"])

    async def test_fallback_gate_rechecks_receiver_window(self):
        """Ревью 03.10.2026: перед запасным вызовом одного revoked мало —
        окно приёмника и согласие могли истечь, пока думал Opus."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            transport = FakeTransport(paths, gate(
                digest_due=True, server_time="2026-08-04T01:40:00Z"))
            collector = collector_for(paths, FakeGateway(paths), transport)
            outcomes = []

            async def refusing_then_late(chats, model, key, revoked,
                                         before_fallback, *_layout):
                await before_fallback()          # внутри окна — проходит
                outcomes.append("inside")
                value = transport.value
                late = (datetime.fromisoformat(
                    value["digest"]["accept_until"].replace("Z", "+00:00"))
                    - datetime.fromisoformat(
                        value["server_time"].replace("Z", "+00:00"))
                ).total_seconds() + 1
                self.assertLess(late, 3600)
                clock = collector.monotonic
                collector.monotonic = lambda: clock() + late
                try:
                    await before_fallback()
                except RuntimeError as exc:
                    outcomes.append(str(exc))
                    raise
                return "не должно дойти"

            collector.digest_function = refusing_then_late
            result = await collector.run_once()
            self.assertEqual(outcomes, [
                "inside", "digest fallback exceeded receiver window"])
            self.assertEqual(result["last_result"], "error")
            self.assertEqual(transport.digest_uploads, [])

    async def test_heartbeat_is_fresh_before_the_model_call(self):
        """04.10.2026: вызов модели может идти до 450 с — heartbeat обязан
        обновиться перед ним, иначе тик с паузой выйдет за 900 с healthcheck."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            transport = FakeTransport(paths, gate(digest_due=True))
            collector = collector_for(paths, FakeGateway(paths), transport)
            seen = []

            class HeartbeatEatingTunnel(FakeTunnel):
                async def start(self):
                    await super().start()
                    paths.heartbeat.unlink()

            async def checking_digest(*_args):
                seen.append(paths.heartbeat.exists())
                return "Общий дайджест"

            collector.tunnel_factory = HeartbeatEatingTunnel
            collector.digest_function = checking_digest
            result = await collector.run_once()
            self.assertEqual(result["last_result"], "uploaded_digest")
            self.assertEqual(seen, [True])

    async def test_primary_digest_keeps_the_configured_model(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            transport = FakeTransport(paths, gate(digest_due=True))
            collector = collector_for(paths, FakeGateway(paths), transport)
            await collector.run_once()
            payload = transport.digest_uploads[-1]
            self.assertEqual(payload["model"],
                             load_settings(paths)["openrouter_model"])
            self.assertNotIn("запасной моделью", payload["digest"])


class TestChatDisplay20261006(unittest.IsolatedAsyncioTestCase):
    """Значки чатов из UI: хранятся локально и доходят до раскладки выпуска."""

    async def test_display_is_saved_shown_and_used_in_the_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            transport = FakeTransport(paths, gate(digest_due=True))
            collector = collector_for(paths, FakeGateway(paths), transport)
            seen = []

            async def capturing(chats, model, key, revoked, before_fallback, layout):
                seen.append(layout)
                return "Общий дайджест"

            collector.digest_function = capturing
            status = await collector.set_chat_display({
                "chat_id": CHAT_IDS[0], "emoji": "🏛", "kind": "news",
                "short_name": " Клуб "})
            self.assertEqual(status["last_result"], "chat_display_saved")
            shown = {row["chat_id"]: row["display"] for row in status["chats"]}
            self.assertEqual(shown[CHAT_IDS[0]],
                             {"emoji": "🏛", "kind": "news", "short_name": "Клуб"})
            self.assertEqual(shown[CHAT_IDS[1]]["emoji"], "💬")
            await collector.run_once()
            layout = seen[-1]
            self.assertEqual([meta.emoji for meta in layout.chats], ["🏛", "💬"])
            self.assertEqual(layout.chats[0].kind, "news")
            self.assertEqual(layout.chats[0].short_name, "Клуб")
            self.assertEqual(layout.digest_date.isoformat(),
                             transport.value["digest"]["digest_date"])

    async def test_bad_input_is_refused_and_broken_file_falls_back(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            collector = collector_for(
                paths, FakeGateway(paths), FakeTransport(paths, gate()))
            for data in (
                    {"chat_id": -1, "emoji": "🏛", "kind": "news", "short_name": None},
                    {"chat_id": CHAT_IDS[0], "emoji": "<b>", "kind": "news",
                     "short_name": None},
                    {"chat_id": CHAT_IDS[0], "emoji": "🏛"}):
                with self.subTest(data=data), self.assertRaises(ValueError):
                    await collector.set_chat_display(data)
            paths.chat_display.write_text("{broken", encoding="utf-8")
            status = await collector.public_status()
            self.assertEqual({row["display"]["emoji"] for row in status["chats"]}, {"💬"})

    async def test_rich_toggle_reaches_layout_and_status(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            transport = FakeTransport(paths, gate(digest_due=True))
            collector = collector_for(paths, FakeGateway(paths), transport)
            seen = []

            async def capturing(chats, model, key, revoked, before_fallback, layout):
                seen.append(layout)
                return "Общий дайджест"

            collector.digest_function = capturing
            status = await collector.public_status()
            self.assertFalse(status["digest_rich"])
            with self.assertRaises(ValueError):
                await collector.set_digest_rich("on")
            await collector.set_chat_display({
                "chat_id": CHAT_IDS[0], "emoji": "🏛", "kind": "discussion",
                "short_name": None})
            status = await collector.set_digest_rich(True)
            self.assertTrue(status["digest_rich"])
            # отдельный файл: chat-display.json остаётся формата 0.2.23 (откат)
            stored = json.loads(paths.chat_display.read_text(encoding="utf-8"))
            self.assertEqual(set(stored), {"schema", "chats"})
            self.assertIn(paths.digest_style, paths.reset_files())
            # значки переживают переключение и наоборот
            self.assertEqual(status["chats"][0]["display"]["emoji"], "🏛")
            await collector.set_chat_display({
                "chat_id": CHAT_IDS[1], "emoji": "🏠", "kind": "discussion",
                "short_name": None})
            await collector.run_once()
            self.assertTrue(seen[-1].rich)
            self.assertEqual([meta.emoji for meta in seen[-1].chats], ["🏛", "🏠"])

    async def test_reset_removes_display_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            collector = collector_for(
                paths, FakeGateway(paths), FakeTransport(paths, gate()))
            await collector.set_chat_display({
                "chat_id": CHAT_IDS[0], "emoji": "🏛", "kind": "discussion",
                "short_name": None})
            self.assertTrue(paths.chat_display.exists())
            self.assertIn(paths.chat_display, paths.reset_files())


class TestRecentRunsJournal20260817(unittest.IsolatedAsyncioTestCase):
    """Журнал прогонов в интерфейсе.

    Статус описывает только последний тик и перезаписывается каждую минуту,
    поэтому редкий отказ жил один тик: разбор падающего digest в августе
    2026 занял день ровно из-за этого. Журнал делает историю видимой, не
    вынося наружу ничего из переписки."""

    def _collector(self, paths):
        return collector_for(paths, FakeGateway(paths),
                             FakeTransport(paths, gate()), [])

    async def test_repeated_results_collapse_and_history_is_bounded(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            collector = self._collector(paths)

            for _ in range(30):
                collector._write_status(last_run_at="2026-08-17T10:00:00+00:00",
                                        last_result="digest_cooldown",
                                        last_error_type=None)
            status = collector._write_status(
                last_run_at="2026-08-17T10:05:00+00:00",
                last_result="error", last_error_type="OpenRouterError")

            runs = status["recent_runs"]
            self.assertLessEqual(len(runs), RECENT_RUNS_LIMIT)
            # тридцать одинаковых тиков — одна строка со счётчиком, иначе
            # ошибка вытеснялась бы из журнала ещё до того, как её увидят
            cooldowns = [row for row in runs if row["result"] == "digest_cooldown"]
            self.assertEqual(len(cooldowns), 1)
            self.assertEqual(cooldowns[0]["repeated"], 30)
            self.assertEqual(runs[-1]["result"], "error")
            self.assertEqual(runs[-1]["error_type"], "OpenRouterError")

    async def test_journal_survives_status_rewrites_and_carries_no_content(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            self._collector(paths)._write_status(
                last_run_at="2026-08-17T10:00:00+00:00",
                last_result="error", last_error_type="OpenRouterError")
            # другой инстанс читает журнал с диска, а не начинает с нуля
            status = await self._collector(paths).public_status()

            runs = status["recent_runs"]
            failures = [row for row in runs if row["result"] == "error"]
            self.assertEqual(failures[-1]["error_type"], "OpenRouterError")
            self.assertEqual(failures[-1]["at"], "2026-08-17T10:00:00+00:00")
            self.assertEqual(
                set(failures[-1]) - {"repeated"},
                {"at", "result", "error_type", "error_detail", "message_count",
                 "failed_chat_count"},
            )

    async def test_distinct_outcomes_are_bounded_and_status_stays_small(self):
        """Граница журнала проверяется РАЗНЫМИ исходами: серия одинаковых
        схлопывается в одну строку и предела не достигает вовсе."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            collector = self._collector(paths)

            for index in range(RECENT_RUNS_LIMIT * 3):
                collector._write_status(
                    last_run_at=f"2026-08-17T03:{index % 60:02d}:00+00:00",
                    last_result="error" if index % 2 else "watched_not_due",
                    last_error_type="OpenRouterError" if index % 2 else None)

            status = json.loads(paths.status.read_text(encoding="utf-8"))
            self.assertEqual(len(status["recent_runs"]), RECENT_RUNS_LIMIT)
            # статус читается с лимитом 16 КБ — журнал обязан в него влезать
            self.assertLess(len(paths.status.read_bytes()), 16 * 1024)

    async def test_non_run_entries_carry_own_time_and_no_inherited_error(self):
        """Ревью 2026-08-17: запись «starting» после ночного падения брала
        время и тип ошибки предыдущего прогона — журнал показывал отказ,
        которого не было, да ещё и датированный чужим часом."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            self._collector(paths)._write_status(
                last_run_at="2026-08-17T03:05:00+00:00", last_result="error",
                last_error_type="OpenRouterError", failed_chat_count=2)
            # рестарт контейнера: конструктор пишет «starting» без last_run_at
            status = await self._collector(paths).public_status()

            starting = [row for row in status["recent_runs"]
                        if row["result"] == "starting"][-1]
            self.assertIsNone(starting["error_type"])
            self.assertIsNone(starting["failed_chat_count"])
            self.assertNotEqual(starting["at"], "2026-08-17T03:05:00+00:00")

    async def test_peer_failure_spike_is_not_collapsed_away(self):
        """Ревью 2026-08-17: схлопывание шло только по result/error_type, и
        одиночный тик, где отвалились все peer'ы, исчезал внутри длинной серии
        одинаковых исходов — то есть ровно та редкая ошибка, ради которой
        журнал и заводился."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            collector = self._collector(paths)

            collector._write_status(last_run_at="2026-08-17T03:00:00+00:00",
                                    last_result="digest_cooldown",
                                    last_error_type=None, failed_chat_count=0)
            collector._write_status(last_run_at="2026-08-17T03:01:00+00:00",
                                    last_result="digest_cooldown",
                                    last_error_type=None, failed_chat_count=16)
            status = collector._write_status(
                last_run_at="2026-08-17T03:02:00+00:00",
                last_result="digest_cooldown", last_error_type=None,
                failed_chat_count=0)

            spikes = [row for row in status["recent_runs"]
                      if row.get("failed_chat_count") == 16]
            self.assertEqual(len(spikes), 1)

    async def test_broken_repeated_value_from_disk_cannot_crash_the_write(self):
        """`repeated` приходит из файла статуса; строка вместо числа роняла бы
        планировщик на int()."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            collector = self._collector(paths)
            collector._write_status(last_result="watched_not_due",
                                    last_error_type=None)
            poisoned = json.loads(paths.status.read_text(encoding="utf-8"))
            poisoned["recent_runs"][-1]["repeated"] = "очень много"
            paths.status.write_text(json.dumps(poisoned), encoding="utf-8")

            # тот же коллектор: он перечитывает статус с диска, а новый
            # экземпляр вписал бы «starting» и разорвал серию
            status = collector._write_status(
                last_result="watched_not_due", last_error_type=None)
            self.assertEqual(status["recent_runs"][-1]["repeated"], 2)


class TestBugDigestOverReceiverLimit20260818(unittest.IsolatedAsyncioTestCase):
    """Выпуск длиннее потолка приёмника обрезается, а не теряется целиком.

    Приложение обновляется раньше приёмника: пока тот объявляет старый
    потолок, длинный выпуск в него не влезает. Падение здесь означало бы
    сутки без дайджеста вместо срезанного хвоста."""

    def setUp(self):
        FakeTunnel.instances.clear()

    async def test_chats_carry_the_link_prefix_of_their_own_peer(self):
        """Префикс ссылки выводится из chat_id того же чата.

        Перепутанный порядок или чужой chat_id дал бы ссылки, ведущие в
        другую группу, — и заметить это можно было бы только по клику."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            calls = []
            await collector_for(
                paths, FakeGateway(paths),
                FakeTransport(paths, gate(digest_due=True)), calls).run_once()

            chats = calls[0][0]
            self.assertTrue(chats)
            expected = {
                title: supergroup_link_prefix(chat_id)
                for chat_id, title in zip(CHAT_IDS, TITLES)
            }
            for chat in chats:
                self.assertEqual(chat.link_prefix, expected[chat.title])
                self.assertTrue(chat.link_prefix.startswith("https://t.me/c/"))

    async def test_long_digest_is_truncated_to_the_gate_limit(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            transport = FakeTransport(paths, gate(digest_due=True))

            async def long_digest(*_args):
                # В потолок дайджеста (24 000 UTF-16 единиц) текст влезает,
                # а в 32 КБ payload старого приёмника — уже нет: кириллица
                # это два байта UTF-8 на единицу.
                return "\n".join(f"Строка {i}: " + "и" * 200
                                  for i in range(100))

            collector = collector_for(paths, FakeGateway(paths), transport)
            collector.digest_function = long_digest
            result = await collector.run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            payload = transport.digest_uploads[-1]
            limit = gate(digest_due=True)["digest"]["max_upload_bytes"]
            self.assertLessEqual(
                len(canonical_json_bytes(payload)), limit)
            self.assertTrue(payload["digest"].endswith(
                DIGEST_TRUNCATION_NOTE.strip()))
            self.assertIn("Строка 0", payload["digest"])


class TestOpenRouterTunnelLifecycle20260818(unittest.IsolatedAsyncioTestCase):
    """Канал до OpenRouter: поднимается на запрос, гасится всегда, digest-only."""

    def setUp(self):
        FakeTunnel.instances.clear()

    async def test_tunnel_is_raised_for_the_request_and_torn_down(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            transport = FakeTransport(paths, gate(digest_due=True))
            digest_calls = []
            result = await collector_for(
                paths, FakeGateway(paths), transport, digest_calls).run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            self.assertEqual(len(FakeTunnel.instances), 1)
            self.assertEqual(FakeTunnel.instances[0].started, 1)
            self.assertEqual(FakeTunnel.instances[0].stopped, 1)

    async def test_tunnel_is_torn_down_even_when_the_request_fails(self):
        """Иначе ssh оставался бы жить после каждой неудачи."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")

            async def failing_digest(*_args):
                raise RuntimeError("OpenRouter refused")

            collector = collector_for(
                paths, FakeGateway(paths), FakeTransport(paths, gate(digest_due=True)))
            collector.digest_function = failing_digest
            result = await collector.run_once()

            self.assertEqual(result["last_result"], "error")
            self.assertEqual(FakeTunnel.instances[-1].stopped, 1)

    async def test_dead_tunnel_after_request_fails_the_attempt(self):
        """Молчаливый успех при умершем канале означал бы дайджест,
        собранный неизвестно каким маршрутом."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")

            class DyingTunnel(FakeTunnel):
                async def start(self):
                    await super().start()
                    self.alive = False

            transport = FakeTransport(paths, gate(digest_due=True))
            collector = collector_for(paths, FakeGateway(paths), transport)
            collector.tunnel_factory = DyingTunnel
            result = await collector.run_once()

            self.assertEqual(result["last_result"], "error")
            self.assertEqual(result["last_error_type"], "TunnelUnavailableError")
            self.assertEqual(transport.digest_uploads, [])

    async def test_keygen_failure_does_not_stop_the_morning_read_ack(self):
        """Инвариант «ошибка digest не блокирует пометку прочитанным»: канал —
        забота только дайджеста, и отказ ssh-keygen не должен уносить
        утреннюю пометку (до 13.09.2026 — монитор упоминаний)."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")

            async def failing_keygen(*_args):
                raise RuntimeError("ssh-keygen failed")

            trace = []
            transport = FakeTransport(paths, gate(digest_due=True), trace)
            gateway = FakeGateway(paths, trace)
            gateway.tops = {CHAT_IDS[0]: 11, CHAT_IDS[1]: 21}
            collector = collector_for(paths, gateway, transport)
            collector.openrouter_keygen_function = failing_keygen
            result = await collector.run_once()

            # пометка прошла: раньше keygen стоял в общем префиксе и ронял
            # тик до обращения к Telegram
            self.assertGreater(transport.gate_calls, 0)
            self.assertIn("read_batch", trace)
            self.assertEqual(result["last_result"], "error")
            self.assertEqual(result["read_ack_result"], "read_acked")


class TestResetWipesTunnelKey20260818(unittest.IsolatedAsyncioTestCase):
    """Ревью 2026-08-18: ключ канала переживал factory reset и оставался
    авторизованным на DO, а его публичная часть светилась в статусе."""

    async def test_factory_reset_deletes_the_tunnel_keypair(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            paths.openrouter_key.write_text("private", encoding="ascii")
            paths.openrouter_public_key.write_text(
                "ssh-ed25519 AAAAold old@sunny-openrouter", encoding="ascii")

            collector = collector_for(
                paths, FakeGateway(paths), FakeTransport(paths, gate()))
            status = await collector.revoke_and_reset()

            self.assertFalse(paths.openrouter_key.exists())
            self.assertFalse(paths.openrouter_public_key.exists())
            self.assertIsNone(status.get("openrouter_public_key"))




class TestBugOpenRouterKeyOnEmptyDay20260819(unittest.IsolatedAsyncioTestCase):
    """Ключ канала обязан родиться на первой же попытке выпуска.

    Генерация стояла в ветке `else:` после `if total == 0`, поэтому на свежем
    экземпляре, у которого первые сутки прошли без сообщений, публичный ключ
    не появлялся в интерфейсе вовсе, и на DO его добавляли руками."""

    async def test_day_without_messages_still_generates_the_channel_key(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            self.assertFalse(paths.openrouter_key.exists())
            gateway = FakeGateway(paths)
            gateway.fetches = {
                chat_id: FetchResult(BASELINE_TOPS[chat_id], [])
                for chat_id in CHAT_IDS
            }
            transport = FakeTransport(paths, gate(digest_due=True))
            collector = collector_for(paths, gateway, transport)
            tunnels_before = len(FakeTunnel.instances)

            result = await collector.run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            self.assertEqual(
                transport.digest_uploads[-1]["total_message_count"], 0)
            self.assertEqual(transport.digest_uploads[-1]["digest"], "")
            self.assertTrue(paths.openrouter_key.exists())
            self.assertIn(
                "sunny-openrouter", result["openrouter_public_key"])
            # Канал при этом не поднимался: запроса к модели на пустых сутках
            # нет, и платить за ssh-сессию не за что.
            self.assertEqual(len(FakeTunnel.instances), tunnels_before)


class TestBugVPNAddressRotation20260819(unittest.IsolatedAsyncioTestCase):
    """Ротация Primary IP не должна убивать Telegram до утра.

    Провайдер меняет адрес узла по расписанию, приложение держит IP-литерал
    (имя резолвится один раз), и Telegram молча пропадает до ручной замены
    узла — 13–16.08 четыре ночи подряд, затем снова 19.08. Подписку на диске
    хранить нельзя, поэтому лечение опирается на имя хоста: оно не секрет.
    """

    @staticmethod
    def _seed_origin(paths, hostname="vpn.example.com"):
        atomic_write_json(paths.vpn_node_origin, {"hostname": hostname}, 0o600)

    def _collector(self, paths, *, runtime, probe, resolved):
        """Резолвер подменяется целиком: DNS в тестах не спрашиваем, но путь
        от имени хоста до узла остаётся продакшновым."""
        def node_resolver(nodes):
            self.assertEqual(nodes[0]["server"], "vpn.example.com")
            return [dict(nodes[0], server=resolved)]

        return Collector(
            paths,
            vpn_runtime_factory=lambda _private: runtime,
            telegram_probe_function=probe,
            node_resolver=node_resolver,
            clock=lambda: NOW,
        )

    async def test_stall_triggers_reresolve_and_commits_the_new_address(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            self._seed_origin(paths)
            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True

            async def probe(*_args):
                return True

            collector = self._collector(
                paths, runtime=runtime, probe=probe, resolved="9.9.9.9")
            collector._telegram_stall_ticks = 3
            self.assertTrue(collector._maybe_start_vpn_reresolve())
            await collector._vpn_repair_task

            self.assertEqual(collector._vpn_repair_state, "succeeded")
            self.assertEqual(read_json(paths.vpn_active_node)["server"], "9.9.9.9")
            # Имя хоста переживает переезд, иначе следующая ротация снова
            # потребовала бы человека.
            self.assertEqual(
                read_json(paths.vpn_node_origin), {"hostname": "vpn.example.com"})

    async def test_single_stall_and_unchanged_address_never_touch_the_route(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            self._seed_origin(paths)
            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True

            async def probe(*_args):
                raise AssertionError("probe must not run")

            collector = self._collector(
                paths, runtime=runtime, probe=probe, resolved=VPN_NODE["server"])
            # Одиночная рябь порога не достигает.
            collector._note_telegram_stall(True)
            collector._note_telegram_stall(True)
            self.assertFalse(collector._maybe_start_vpn_reresolve())
            # Успешный тик обнуляет счётчик.
            collector._note_telegram_stall(False)
            self.assertEqual(collector._telegram_stall_ticks, 0)

            collector._telegram_stall_ticks = 3
            self.assertTrue(collector._maybe_start_vpn_reresolve())
            await collector._vpn_repair_task

            # Адрес не менялся — маршрут не гасили и узел не переписывали.
            self.assertEqual(collector._vpn_repair_state, "failed")
            self.assertEqual(runtime.stop_calls, 0)
            self.assertEqual(runtime.starts, [])
            self.assertEqual(read_json(paths.vpn_active_node), VPN_NODE)

    async def test_without_a_known_origin_nothing_starts(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True

            async def probe(*_args):
                raise AssertionError("probe must not run")

            collector = self._collector(
                paths, runtime=runtime, probe=probe, resolved="9.9.9.9")
            collector._telegram_stall_ticks = 9
            # Узел настроен старой версией: имени хоста рядом нет, и выдумать
            # его нельзя — остаётся ручная замена.
            self.assertFalse(collector._maybe_start_vpn_reresolve())
            self.assertIsNone(collector._vpn_repair_task)

    async def test_cooldown_blocks_a_second_attempt(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            self._seed_origin(paths)
            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True

            async def probe(*_args):
                return True

            collector = self._collector(
                paths, runtime=runtime, probe=probe, resolved="9.9.9.9")
            collector._telegram_stall_ticks = 3
            self.assertTrue(collector._maybe_start_vpn_reresolve())
            await collector._vpn_repair_task
            collector._telegram_stall_ticks = 3
            # Вторая попытка внутри окна: DNS не обновляется мгновенно, а
            # каждая попытка гасит рабочий маршрут.
            self.assertFalse(collector._maybe_start_vpn_reresolve())

    async def test_replacement_rewrites_the_origin_of_the_new_node(self):
        """Имя хоста обязано меняться вместе с узлом.

        Осталось бы прежним — авторезолв повёл бы следующую ротацию на
        адрес чужого узла, и отказ выглядел бы как «VPN просто не работает».
        """
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            seed_vpn_repair_protected_files(paths)
            self._seed_origin(paths, "old.example.com")
            fresh = copy.deepcopy(VPN_NODE)
            fresh["server"] = "5.5.5.5"

            async def fetch(_source):
                return [{**fresh, "origin": "new.example.com"}]

            async def probe(*_args):
                return True

            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True
            collector = Collector(
                paths,
                vpn_runtime_factory=lambda _private: runtime,
                subscription_fetcher=fetch,
                telegram_probe_function=probe,
                clock=lambda: NOW,
            )
            await collector.replace_vpn(
                "https://subscription.example/client?token=secret")
            await collector._vpn_repair_task

            self.assertEqual(read_json(paths.vpn_active_node), fresh)
            self.assertEqual(
                read_json(paths.vpn_node_origin), {"hostname": "new.example.com"})

    async def test_every_chat_failing_counts_as_a_stall_through_run_once(self):
        """Самая частая форма мёртвого маршрута — не зависание.

        Пиры отваливаются каждый по своему таймауту, батч возвращается
        штатно, и раньше такой тик считался УСПЕХОМ и обнулял счётчик:
        авторезолв не запускался ни разу именно в целевом сценарии."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            self._seed_origin(paths)
            gateway = FakeGateway(paths)
            gateway.top_failures = list(CHAT_IDS)
            collector = collector_for(
                paths, gateway, FakeTransport(paths, gate(digest_due=False)))
            collector.node_resolver = lambda nodes: [
                dict(nodes[0], server="9.9.9.9")]

            async def probe(*_args):
                return True

            collector.telegram_probe_function = probe

            for _ in range(collector_module.VPN_STALL_TICKS_BEFORE_RERESOLVE):
                gateway.top_failures = list(CHAT_IDS)
                await collector.run_once()

            self.assertIsNotNone(collector._vpn_repair_task)
            await collector._vpn_repair_task
            self.assertEqual(read_json(paths.vpn_active_node)["server"], "9.9.9.9")

    async def test_connection_error_counts_as_a_stall_through_run_once(self):
        """Протухший адрес, переиспользованный другим арендатором, отвечает
        RST: Telethon поднимает ConnectionError задолго до таймаута, и тик
        уходит в общий except. Этот путь тоже обязан взводить детектор."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            self._seed_origin(paths)
            gateway = FakeGateway(paths)

            async def dead_route(*_args, **_kwargs):
                raise ConnectionError("Connection to Telegram failed")

            gateway.snapshot_peer_tops = dead_route
            collector = collector_for(
                paths, gateway, FakeTransport(paths, gate(digest_due=False)))
            collector.node_resolver = lambda nodes: [
                dict(nodes[0], server="9.9.9.9")]

            async def probe(*_args):
                return True

            collector.telegram_probe_function = probe

            for _ in range(collector_module.VPN_STALL_TICKS_BEFORE_RERESOLVE):
                status = await collector.run_once()
            self.assertEqual(status["last_error_type"], "ConnectionError")

            self.assertIsNotNone(collector._vpn_repair_task)
            await collector._vpn_repair_task

    async def test_cooldown_expires_and_allows_a_second_attempt(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            self._seed_origin(paths)
            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True
            clock = [1000.0]

            async def probe(*_args):
                return True

            def node_resolver(nodes):
                return [dict(nodes[0], server="9.9.9.9")]

            collector = Collector(
                paths,
                vpn_runtime_factory=lambda _private: runtime,
                telegram_probe_function=probe,
                node_resolver=node_resolver,
                clock=lambda: NOW,
                monotonic=lambda: clock[0],
            )
            collector._telegram_stall_ticks = (
                collector_module.VPN_STALL_TICKS_BEFORE_RERESOLVE)
            self.assertTrue(collector._maybe_start_vpn_reresolve())
            await collector._vpn_repair_task

            collector._telegram_stall_ticks = (
                collector_module.VPN_STALL_TICKS_BEFORE_RERESOLVE)
            self.assertFalse(collector._maybe_start_vpn_reresolve())
            clock[0] += collector_module.VPN_RERESOLVE_COOLDOWN_S + 1
            collector._telegram_stall_ticks = (
                collector_module.VPN_STALL_TICKS_BEFORE_RERESOLVE)
            # Окно истекло — следующая ротация не должна ждать человека.
            self.assertTrue(collector._maybe_start_vpn_reresolve())
            await collector._vpn_repair_task

    async def test_attempt_that_never_reached_a_probe_keeps_its_window(self):
        """Мёртвый маршрут растягивает тик, и авторезолв может не дождаться
        run_lock. Списать за это получасовое окно — значит отложить лечение
        именно из-за той поломки, которую лечим."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            self._seed_origin(paths)
            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True

            async def probe(*_args):
                raise AssertionError("probe must not run")

            collector = self._collector(
                paths, runtime=runtime, probe=probe, resolved="9.9.9.9")
            await collector.run_lock.acquire()
            try:
                with patch.object(
                        collector_module, "VPN_REPAIR_RUN_LOCK_TIMEOUT_S", 0.01):
                    collector._telegram_stall_ticks = (
                        collector_module.VPN_STALL_TICKS_BEFORE_RERESOLVE)
                    self.assertTrue(collector._maybe_start_vpn_reresolve())
                    await collector._vpn_repair_task
            finally:
                collector.run_lock.release()

            self.assertEqual(collector._vpn_repair_state, "failed")
            self.assertIsNone(collector._vpn_reresolve_after_mono)
            collector._telegram_stall_ticks = (
                collector_module.VPN_STALL_TICKS_BEFORE_RERESOLVE)
            self.assertTrue(collector._maybe_start_vpn_reresolve())
            await collector._vpn_repair_task

    async def test_factory_reset_removes_the_origin(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            self._seed_origin(paths)
            self.assertIn(paths.vpn_node_origin, paths.reset_files())


if __name__ == "__main__":
    unittest.main()


NEW_CHAT_ID = -1003334567890
NEW_PEER = PeerSpec("channel", 3334567890, 555444)


def seed_pending_extension(paths: Paths) -> list:
    """Чат принят расширением и ждёт extension baseline; вернуть порядок."""
    settings = read_json(paths.settings)
    settings["chats"] = sorted(
        settings["chats"] + [{
            "chat_id": NEW_CHAT_ID, "title": "Добавленный чат",
            "peer": NEW_PEER.as_dict(), "initial_message_id": 0,
        }], key=lambda row: row["chat_id"])
    atomic_write_json(paths.settings, settings)
    order = [row["chat_id"] for row in settings["chats"]]
    watch = read_json(paths.watch_state)
    watch["monitor_cursors"] = collector_module._extended_cursor_rows(
        watch["monitor_cursors"], NEW_CHAT_ID,
        {"chat_id": NEW_CHAT_ID, "through_message_id": 0}, order)
    watch["chats"] = collector_module._extended_cursor_rows(
        watch["chats"], NEW_CHAT_ID,
        {"chat_id": NEW_CHAT_ID, "scan_through_message_id": 0,
         "read_pending_through_message_id": 0,
         "read_acked_through_message_id": 0}, order)
    watch["pending_extension_chat_ids"] = [NEW_CHAT_ID]
    atomic_write_json(paths.watch_state, watch)
    return order


def extension_gateway(gateway, order):
    gateway.expected_chat_ids = order
    gateway.tops = {**BASELINE_TOPS, NEW_CHAT_ID: 4242}
    gateway.boundary[NEW_CHAT_ID] = 0
    gateway.fetches[NEW_CHAT_ID] = FetchResult(
        1, [SelectedMessage(1, 9, NOW, "text-new")])
    return gateway


def extended_gate(**kwargs):
    """Gate приёмника, уже объявившего новый чат с нулевым курсором."""
    cursors = {**BASELINE_TOPS, NEW_CHAT_ID: 0}
    ordered = sorted(cursors)
    return gate(monitor_cursors={key: cursors[key] for key in ordered},
                digest_cursors={key: 0 for key in ordered}, **kwargs)


class TestChatSetExtension20260820(unittest.IsolatedAsyncioTestCase):
    """Приложение подхватывает чат, добавленный на приёмнике.

    Порядок именно такой: расширение объявляет сервер, приложение только
    принимает. Иначе взломанный Umbrel мог бы расширить себе доступ сам, а
    набор чатов — это то, что решает владелец сервера.
    """

    def _extended_gate(self):
        cursors = {chat_id: BASELINE_TOPS[chat_id] for chat_id in CHAT_IDS}
        cursors[NEW_CHAT_ID] = 0
        ordered = sorted(cursors)
        value = gate(monitor_cursors={key: cursors[key] for key in ordered},
                     digest_cursors={key: 0 for key in ordered})
        return value

    async def test_extension_baseline_is_sent_for_the_new_chat_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")

            # Сервер объявил новый чат, приложение уже приняло его в settings.
            settings = read_json(paths.settings)
            settings["chats"] = sorted(
                settings["chats"] + [{
                    "chat_id": NEW_CHAT_ID,
                    "title": "Добавленный чат",
                    "peer": NEW_PEER.as_dict(),
                    "initial_message_id": 0,
                }],
                key=lambda row: row["chat_id"])
            atomic_write_json(paths.settings, settings)
            watch = read_json(paths.watch_state)
            order = [row["chat_id"] for row in settings["chats"]]
            watch["monitor_cursors"] = collector_module._extended_cursor_rows(
                watch["monitor_cursors"], NEW_CHAT_ID,
                {"chat_id": NEW_CHAT_ID, "through_message_id": 0}, order)
            watch["chats"] = collector_module._extended_cursor_rows(
                watch["chats"], NEW_CHAT_ID,
                {"chat_id": NEW_CHAT_ID, "scan_through_message_id": 0,
                 "read_pending_through_message_id": 0,
                 "read_acked_through_message_id": 0}, order)
            watch["pending_extension_chat_ids"] = [NEW_CHAT_ID]
            atomic_write_json(paths.watch_state, watch)

            gateway = FakeGateway(paths)
            gateway.tops = {**BASELINE_TOPS, NEW_CHAT_ID: 4242}
            gateway.assert_exact_selected = lambda selected: None
            transport = FakeTransport(paths, self._extended_gate())
            transport.expected_chat_ids = order
            await collector_for(paths, gateway, transport).run_once()

            uploads = [row for row in transport.monitor_uploads
                       if row["kind"] == "extension_baseline"]
            self.assertEqual(len(uploads), 1)
            payload = uploads[0]
            # Только новый чат, от нуля, и цепочка продолжается.
            self.assertEqual(
                payload["ranges"],
                [{"chat_id": NEW_CHAT_ID, "from_message_id_exclusive": 0,
                  "through_message_id": 4242}])
            self.assertGreater(payload["sequence"], 1)
            self.assertIsNotNone(payload["previous_sha256"])
            self.assertEqual(payload["events"], [])

    async def test_settled_chats_never_get_a_second_extension(self):
        """Курсор работающего чата не должен обнуляться расширением."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            transport = FakeTransport(paths, gate(digest_due=False))

            await collector_for(paths, gateway, transport).run_once()

            self.assertEqual(
                [row for row in transport.monitor_uploads
                 if row["kind"] == "extension_baseline"], [])

    async def test_extend_chats_accepts_only_the_announced_chat(self):
        """Продовый путь целиком: без него фаза `resolving_extension` уходила
        в settings.json, которого load_settings не принимает, и приложение
        переставало работать вообще — ревью нашло это на реальном прогоне."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.dialogs = [DialogCandidate(
                NEW_CHAT_ID, "Добавленный чат", NEW_PEER)]
            transport = FakeTransport(paths, self._extended_gate())
            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True
            collector = collector_for(paths, gateway, transport, runtime=runtime)

            status = await collector.extend_chats("https://t.me/c/3334567890/12")

            self.assertEqual(status["last_result"], "chat_extension_accepted")
            settings = read_json(paths.settings)
            # Фаза откатилась, файл читается — иначе приложение мертво.
            self.assertEqual(settings["phase"], "chat_locked")
            collector_module.load_settings(paths)
            order = [row["chat_id"] for row in settings["chats"]]
            self.assertEqual(order, sorted(order))
            self.assertIn(NEW_CHAT_ID, order)
            watch = read_json(paths.watch_state)
            self.assertEqual(
                [row["chat_id"] for row in watch["monitor_cursors"]], order)
            self.assertEqual([row["chat_id"] for row in watch["chats"]], order)

    async def test_extend_chats_raises_the_vpn_itself_after_a_restart(self):
        """13.09.2026: пустые тики больше не поднимают VPN. После рестарта
        вне утреннего окна маршрута нет, и ручное расширение набора обязано
        поднять его само, а не упасть на проверке готовности SOCKS."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.dialogs = [DialogCandidate(
                NEW_CHAT_ID, "Добавленный чат", NEW_PEER)]
            transport = FakeTransport(paths, self._extended_gate())
            runtime = FakeVPNRuntime(paths.private_dir)
            collector = collector_for(paths, gateway, transport, runtime=runtime)
            collector.trigger_run = lambda: False

            status = await collector.extend_chats("https://t.me/c/3334567890/12")

            self.assertEqual(status["last_result"], "chat_extension_accepted")
            self.assertEqual(runtime.starts, [VPN_NODE])
            self.assertTrue(runtime.ready)
            self.assertEqual(read_json(paths.settings)["phase"], "chat_locked")

    async def test_extend_chats_refuses_a_chat_the_receiver_never_announced(self):
        """Иначе приложение добавляло бы себе доступ само — ровно то, ради
        чего расширение начинается на сервере."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.dialogs = [DialogCandidate(
                -1009999999999, "Чужой чат", PeerSpec("channel", 9999999999, 1))]
            transport = FakeTransport(paths, self._extended_gate())
            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True
            collector = collector_for(paths, gateway, transport, runtime=runtime)

            with self.assertRaises(RuntimeError):
                await collector.extend_chats("https://t.me/c/9999999999/1")

            settings = read_json(paths.settings)
            self.assertEqual(settings["phase"], "chat_locked")
            self.assertNotIn(
                -1009999999999, [row["chat_id"] for row in settings["chats"]])

    async def test_extend_chats_refuses_when_the_gate_announced_nothing(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            transport = FakeTransport(paths, gate(digest_due=False))
            collector = collector_for(paths, FakeGateway(paths), transport)

            with self.assertRaisesRegex(RuntimeError, "has not announced"):
                await collector.extend_chats("https://t.me/c/3334567890/12")
            self.assertEqual(read_json(paths.settings)["phase"], "chat_locked")

    async def test_chat_without_messages_never_looks_like_an_extension(self):
        """Пустая группа даёт нулевой курсор и локально, и у приёмника.

        Пока «новизна» выводилась из нулей, такой чат бесконечно получал бы
        чужой extension_baseline и валил монитор — к расширению он отношения
        не имеет."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            watch = read_json(paths.watch_state)
            empty_id = CHAT_IDS[0]
            for row in watch["chats"]:
                if row["chat_id"] == empty_id:
                    row["scan_through_message_id"] = 0
            for row in watch["monitor_cursors"]:
                if row["chat_id"] == empty_id:
                    row["through_message_id"] = 0
            atomic_write_json(paths.watch_state, watch)

            cursors = dict(BASELINE_TOPS)
            cursors[empty_id] = 0
            transport = FakeTransport(paths, gate(monitor_cursors=cursors))
            await collector_for(paths, FakeGateway(paths), transport).run_once()

            self.assertEqual(
                [row for row in transport.monitor_uploads
                 if row["kind"] == "extension_baseline"], [])

    async def test_extension_repairs_the_digest_checkpoint(self):
        """Чекпойнт дайджеста сверяется с набором строгим равенством и
        переписывается только после успешного выпуска. Не дополнив его при
        расширении, мы теряли бы дайджест навсегда."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            atomic_write_json(paths.acknowledged, {
                "schema": "sunny.personal-chats.digest-ack.v1",
                "digest_date": "2026-08-03",
                "cursors": [
                    {"chat_id": chat_id, "through_message_id": 10}
                    for chat_id in CHAT_IDS
                ],
            })
            gateway = FakeGateway(paths)
            gateway.dialogs = [DialogCandidate(
                NEW_CHAT_ID, "Добавленный чат", NEW_PEER)]
            runtime = FakeVPNRuntime(paths.private_dir)
            runtime.ready = True
            collector = collector_for(
                paths, gateway, FakeTransport(paths, self._extended_gate()),
                runtime=runtime)

            await collector.extend_chats("https://t.me/c/3334567890/12")

            acknowledged = read_json(paths.acknowledged)
            order = [row["chat_id"] for row in read_json(paths.settings)["chats"]]
            self.assertEqual(
                [row["chat_id"] for row in acknowledged["cursors"]], order)
            self.assertEqual(
                next(row["through_message_id"] for row in acknowledged["cursors"]
                     if row["chat_id"] == NEW_CHAT_ID), 0)

    async def test_tick_survives_the_window_before_the_chat_is_accepted(self):
        """Окно между `extend_chat_set.sh` и принятием чата в приложении.

        Приёмник уже объявил новый курсор, локально чата ещё нет. Сверка
        позиции цепочки сравнивает КОРТЕЖ курсоров, поэтому вслепую она
        роняла каждый тик — вместе с дайджестом, который к расширению
        отношения не имеет."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            # settings и watch-state ещё СТАРЫЕ: приложение не приняло чат.
            transport = FakeTransport(paths, self._extended_gate())
            status = await collector_for(
                paths, FakeGateway(paths), transport).run_once()

            self.assertNotEqual(status["last_result"], "error")
            self.assertIsNone(status["last_error_type"])
            # Никакого extension baseline: чат ещё не принят приложением.
            self.assertEqual(
                [row for row in transport.monitor_uploads
                 if row["kind"] == "extension_baseline"], [])

    async def test_real_chain_jump_is_still_refused(self):
        """Послабление не должно проглотить настоящий откат цепочки — ради
        него проверка и писалась."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            jumped = gate(monitor_sequence=99, monitor_previous="c" * 64)
            status = await collector_for(
                paths, FakeGateway(paths),
                FakeTransport(paths, jumped)).run_once()

            self.assertEqual(status["last_result"], "error")
            self.assertEqual(status["last_error_type"], "ReceiverChainError")

    async def test_extension_survives_a_lost_upload_acknowledgement(self):
        """Обрыв между выгрузкой extension baseline и записью состояния.

        Это штатная авария, ради которой существует `monitor_pending`.
        Пока метку снимала только ветка отправки, восстановление ломалось
        навсегда: следующий тик снова считал чат ожидающим и падал на
        несовпадении курсора — то есть исправление делало аварию фатальной."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            settings = read_json(paths.settings)
            settings["chats"] = sorted(
                settings["chats"] + [{
                    "chat_id": NEW_CHAT_ID, "title": "Добавленный чат",
                    "peer": NEW_PEER.as_dict(), "initial_message_id": 0,
                }], key=lambda row: row["chat_id"])
            atomic_write_json(paths.settings, settings)
            order = [row["chat_id"] for row in settings["chats"]]
            watch = read_json(paths.watch_state)
            watch["monitor_cursors"] = collector_module._extended_cursor_rows(
                watch["monitor_cursors"], NEW_CHAT_ID,
                {"chat_id": NEW_CHAT_ID, "through_message_id": 0}, order)
            watch["chats"] = collector_module._extended_cursor_rows(
                watch["chats"], NEW_CHAT_ID,
                {"chat_id": NEW_CHAT_ID, "scan_through_message_id": 0,
                 "read_pending_through_message_id": 0,
                 "read_acked_through_message_id": 0}, order)
            watch["pending_extension_chat_ids"] = [NEW_CHAT_ID]
            atomic_write_json(paths.watch_state, watch)

            gateway = FakeGateway(paths)
            gateway.tops = {**BASELINE_TOPS, NEW_CHAT_ID: 4242}
            gateway.expected_chat_ids = order
            transport = FakeTransport(paths, self._extended_gate())
            transport.expected_chat_ids = order
            transport.lose_monitor_ack = True
            collector = collector_for(paths, gateway, transport)

            first = await collector.run_once()
            self.assertEqual(first["last_result"], "error")

            # Приёмник расширение принял, квитанция потеряна — второй тик
            # обязан довести дело до конца, а не встать навсегда.
            accepted = {**BASELINE_TOPS, NEW_CHAT_ID: 4242}
            transport.value = gate(
                monitor_sequence=3, monitor_previous=transport.monitor_uploads[-1][
                    "content_sha256"],
                monitor_cursors={key: accepted[key] for key in order},
                digest_cursors={key: 0 for key in order})
            second = await collector.run_once()

            self.assertNotEqual(second["last_result"], "error")
            watch = read_json(paths.watch_state)
            self.assertNotIn("pending_extension_chat_ids", watch)
            self.assertEqual(
                len([row for row in transport.monitor_uploads
                     if row["kind"] == "extension_baseline"]), 1)


def seed_digest_ack(paths: Paths, *, digest_date: str, cursors,
                    sequence: int = 1, content_sha256: str = "c" * 64):
    atomic_write_json(paths.acknowledged, {
        "schema": collector_module.DIGEST_ACKNOWLEDGED_SCHEMA,
        "source_id": SOURCE_ID,
        "sequence": sequence,
        "content_sha256": content_sha256,
        "digest_date": digest_date,
        "cursors": [
            {"chat_id": chat_id, "through_message_id": cursors[chat_id]}
            for chat_id in CHAT_IDS
        ],
    })


class TestBugDigestExtendedChat20260825(unittest.IsolatedAsyncioTestCase):
    """Выпуск пересказывал историю чата с самого начала.

    Инцидент 21–25.08.2026 («Петровский остров»): чат, добавленный
    расширением, приходит с нулевым курсором посреди живой цепочки. Нижнюю
    временную границу выводил только ПЕРВЫЙ выпуск (`sequence == 1`), поэтому
    такой чат вычитывался от начала истории: пять суточных выпусков подряд
    пересказывали переписку 2023 года, продвигая курсор на бюджет промпта в
    сутки (0 → 454 при вершине чата 8398). Свежие сообщения этого чата в
    выпуск при этом не попадали вовсе.

    Тестов на ВТОРОЙ и последующие выпуски в наборе не было ни одного — все
    проверяли `sequence == 1`, где баг не воспроизводится.
    """

    def _second_issue(self, digest_cursors):
        return gate(
            digest_due=True, digest_sequence=2, digest_previous="c" * 64,
            digest_cursors=digest_cursors,
        )

    async def test_zero_cursor_mid_chain_starts_at_the_window_not_at_history(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            cursors = {CHAT_IDS[0]: 900, CHAT_IDS[1]: 0}
            seed_digest_ack(paths, digest_date="2026-08-03", cursors=cursors)
            gateway = FakeGateway(paths)
            gateway.boundary = {CHAT_IDS[0]: 880, CHAT_IDS[1]: 8300}
            gateway.fetches = {
                CHAT_IDS[0]: FetchResult(912, [SelectedMessage(905, 7, NOW, "A")]),
                CHAT_IDS[1]: FetchResult(8320, [SelectedMessage(8310, 8, NOW, "B")]),
            }
            transport = FakeTransport(paths, self._second_issue(cursors))

            result = await collector_for(paths, gateway, transport).run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            # Чтение начинается с границы окна, а не с нуля.
            self.assertEqual(
                [call["start"] for call in gateway.fetch_calls], [900, 8300])
            self.assertTrue(all(call["not_before"] == NOW - timedelta(hours=72)
                                for call in gateway.fetch_calls))
            self.assertEqual(
                [call[1] for call in gateway.boundary_calls],
                [NOW - timedelta(hours=72)] * len(CHAT_IDS))
            # А в цепочку по-прежнему уезжает курсор, объявленный приёмником:
            # прыжок вперёд не имеет права выглядеть как разрыв цепочки.
            payload = transport.digest_uploads[0]
            self.assertEqual(
                [row["from_message_id_exclusive"] for row in payload["chat_ranges"]],
                [900, 0])
            self.assertEqual(
                [row["through_message_id"] for row in payload["chat_ranges"]],
                [912, 8320])

    async def test_missed_days_stretch_the_window_instead_of_dropping_them(self):
        """Приложение простаивало 13–16.08.2026 на протухшем адресе узла.

        Жёсткая ретроспектива тихо срезала бы переписку тех суток, поэтому
        окно растягивается ровно на пропущенные дни.
        """
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            cursors = {CHAT_IDS[0]: 900, CHAT_IDS[1]: 700}
            seed_digest_ack(paths, digest_date="2026-07-31", cursors=cursors)
            gateway = FakeGateway(paths)
            gateway.boundary = {CHAT_IDS[0]: 0, CHAT_IDS[1]: 0}
            gateway.fetches = {
                CHAT_IDS[0]: FetchResult(912, [SelectedMessage(905, 7, NOW, "A")]),
                CHAT_IDS[1]: FetchResult(712, [SelectedMessage(705, 8, NOW, "B")]),
            }
            transport = FakeTransport(paths, self._second_issue(cursors))

            result = await collector_for(paths, gateway, transport).run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            expected = NOW - timedelta(hours=72) - timedelta(days=3)
            self.assertTrue(all(call["not_before"] == expected
                                for call in gateway.fetch_calls))
            self.assertEqual(
                [call[1] for call in gateway.boundary_calls],
                [expected] * len(CHAT_IDS))

    async def test_skipped_tail_of_a_live_chat_is_announced_in_the_issue(self):
        """Подтяжка курсора к границе может съесть непрочитанный хвост.

        `fetch` обрывается на бюджете промпта и оставляет остаток суток
        следующему выпуску. Если тот остаток переживёт окно, курсор через
        него перепрыгнет: в wire это не видно вовсе (диапазон объявляется от
        курсора приёмника), в статусе тоже. Поэтому выпуск обязан сказать о
        пропаже вслух — тихий скип и есть худший из отказов.

        У чата, впервые вошедшего в набор (`start == 0`), пропущенное — это
        его прежняя история, и предупреждать не о чем.
        """
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            cursors = {CHAT_IDS[0]: 900, CHAT_IDS[1]: 0}
            seed_digest_ack(paths, digest_date="2026-08-03", cursors=cursors)
            gateway = FakeGateway(paths)
            # Первый чат живой и отстал, второй только вошёл в набор.
            gateway.boundary = {CHAT_IDS[0]: 1500, CHAT_IDS[1]: 8300}
            gateway.fetches = {
                CHAT_IDS[0]: FetchResult(1600, [SelectedMessage(1550, 7, NOW, "A")]),
                CHAT_IDS[1]: FetchResult(8320, [SelectedMessage(8310, 8, NOW, "B")]),
            }
            transport = FakeTransport(paths, self._second_issue(cursors))

            result = await collector_for(paths, gateway, transport).run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            self.assertEqual(
                [call["start"] for call in gateway.fetch_calls], [1500, 8300])
            text = transport.digest_uploads[0]["digest"]
            self.assertTrue(text.startswith(DIGEST_SKIP_NOTE_HEAD), text[:120])
            self.assertIn(f"{TITLES[0]}: диапазон ID 901–1500", text)
            # Про чат, вошедший в набор этим выпуском, предупреждения нет.
            self.assertNotIn(TITLES[1], text.split("\n\n")[0])
            self.assertIn("Общий дайджест", text)

    async def test_empty_issue_preserves_gap_until_text_warning_is_possible(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            cursors = {CHAT_IDS[0]: 900, CHAT_IDS[1]: 100}
            seed_digest_ack(paths, digest_date="2026-08-03", cursors=cursors)
            gateway = FakeGateway(paths)
            gateway.boundary = {CHAT_IDS[0]: 1500, CHAT_IDS[1]: 100}
            gateway.fetches = {
                CHAT_IDS[0]: FetchResult(1600, []),
                CHAT_IDS[1]: FetchResult(110, []),
            }
            transport = FakeTransport(paths, self._second_issue(cursors))

            result = await collector_for(paths, gateway, transport).run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            payload = transport.digest_uploads[0]
            self.assertTrue(payload["empty"])
            self.assertEqual(payload["digest"], "")
            self.assertEqual([row["through_message_id"] for row in payload["chat_ranges"]],
                             [900, 110])

    async def test_first_issue_of_a_chat_announces_nothing(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            cursors = {CHAT_IDS[0]: 900, CHAT_IDS[1]: 0}
            seed_digest_ack(paths, digest_date="2026-08-03", cursors=cursors)
            gateway = FakeGateway(paths)
            gateway.boundary = {CHAT_IDS[0]: 880, CHAT_IDS[1]: 8300}
            gateway.fetches = {
                CHAT_IDS[0]: FetchResult(912, [SelectedMessage(905, 7, NOW, "A")]),
                CHAT_IDS[1]: FetchResult(8320, [SelectedMessage(8310, 8, NOW, "B")]),
            }
            transport = FakeTransport(paths, self._second_issue(cursors))

            await collector_for(paths, gateway, transport).run_once()

            self.assertEqual(
                transport.digest_uploads[0]["digest"], "Общий дайджест")


class TestBugDigestFairPromptBudget20260927(unittest.IsolatedAsyncioTestCase):
    """261: свободная доля тихих чатов не должна старить хвост активного.

    Регресс воспроизводит недостаток равного деления: активный чат упирается
    в свою долю при свободном месте тихого. Metadata seq27–33 этому
    соответствуют (34–54 выбранных строки у одного chat_index и нули у
    нескольких других), но не доказывают содержимое старого ID-диапазона.
    Первый проход остаётся равным;
    второй расходует только неиспользованный общий бюджет поровну между теми,
    кого gateway действительно остановил на лимите.
    """

    def _message(self, message_id, text):
        return SelectedMessage(message_id, 7, NOW, text)

    @staticmethod
    def _selector_gateway(rows):
        """Настоящий selector на локальном Telethon transport без сети."""
        class SelectorClient:
            async def connect(self):
                pass

            async def disconnect(self):
                pass

            async def is_user_authorized(self):
                return True

            async def get_messages(self, peer, **kwargs):
                return [row for row in rows[peer.telegram_chat_id()]
                        if row.date <= kwargs["offset_date"]][-1:]

            def iter_messages(self, peer, **kwargs):
                selected = [
                    row for row in rows[peer.telegram_chat_id()]
                    if kwargs["min_id"] < row.id < kwargs["max_id"]
                ]

                async def iterator():
                    for row in selected[:kwargs["limit"]]:
                        yield row

                return iterator()

        class SelectorUtils:
            @staticmethod
            def get_peer_id(peer_id):
                return peer_id

        class SelectorGateway(TelethonGateway):
            def __init__(self):
                super().__init__(12345, "a" * 32, {
                    "proxy_type": "socks5", "addr": "127.0.0.1",
                    "port": 7891, "rdns": True,
                })
                self.client = SelectorClient()

            def _client(self, _session):
                return self.client

            def _input_peer(self, peer):
                return peer

            def _modules(self):
                return None, SelectorUtils, None, None, None, None, None

            async def snapshot_peer_tops(self, _session, selected):
                return ({chat_id: 0 for chat_id, _ in selected}, [])

            async def acknowledge_reads(self, _session, targets, *, topics_only=()):
                return [chat_id for chat_id, _, _ in targets], [], []

        return SelectorGateway()

    async def test_busy_first_and_last_reclaim_quiet_chat_share_without_order_bias(self):
        for busy_index in (0, 1):
            with self.subTest(busy_index=busy_index), tempfile.TemporaryDirectory() as temporary:
                paths = make_paths(Path(temporary))
                seed_locked(paths, watch_phase="active")
                gateway = FakeGateway(paths)
                busy_id = CHAT_IDS[busy_index]
                quiet_id = CHAT_IDS[1 - busy_index]
                first = FetchResult(101, [self._message(101, "первая")], True)
                first_messages = list(first.messages)
                refill = FetchResult(102, [self._message(102, "вторая")])
                gateway.fetches = {
                    busy_id: [first, refill],
                    quiet_id: FetchResult(200, []),
                }
                transport = FakeTransport(paths, gate(digest_due=True))

                result = await collector_for(paths, gateway, transport).run_once()

                self.assertEqual(result["last_result"], "uploaded_digest")
                calls = [row for row in gateway.fetch_calls if row["chat_id"] == busy_id]
                self.assertEqual(len(calls), 2)
                self.assertEqual(calls[1]["start"], 101)
                self.assertEqual(calls[1]["prefix"], first_messages)
                # Вторая выборка получает всю реально свободную долю тихого
                # чата, но только после его равного первого прохода.
                used = prompt_size(first_messages, TITLES[busy_index]) - PROMPT_PREFIX_BYTES
                expected = (prompt_size(first_messages, TITLES[busy_index])
                            + MAX_PROMPT_BYTES - PROMPT_PREFIX_BYTES - used)
                self.assertEqual(calls[1]["budget"], expected)
                payload = transport.digest_uploads[0]
                busy_range = next(row for row in payload["chat_ranges"]
                                  if row["chat_id"] == busy_id)
                self.assertEqual(busy_range["through_message_id"], 102)
                self.assertEqual(busy_range["message_count"], 2)

    async def test_two_busy_chats_split_the_free_budget_equally(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            first = {
                chat_id: FetchResult(100 + index, [self._message(100 + index, title)], True)
                for index, (chat_id, title) in enumerate(zip(CHAT_IDS, TITLES))
            }
            gateway.fetches = {
                chat_id: [first[chat_id], FetchResult(200 + index, [])]
                for index, chat_id in enumerate(CHAT_IDS)
            }
            transport = FakeTransport(paths, gate(digest_due=True))

            result = await collector_for(paths, gateway, transport).run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            refills = [row for row in gateway.fetch_calls if row["prefix"]]
            self.assertEqual(len(refills), 2)
            added = [
                row["budget"] - prompt_size(row["prefix"], row["title"])
                for row in refills
            ]
            used_rows = sum(
                prompt_size(first[chat_id].messages, title) - PROMPT_PREFIX_BYTES
                for chat_id, title in zip(CHAT_IDS, TITLES)
            )
            expected = (
                MAX_PROMPT_BYTES - PROMPT_PREFIX_BYTES - used_rows - 1
            ) // len(CHAT_IDS)
            self.assertEqual(added, [expected, expected])

    async def test_deferred_chat_keeps_its_initial_share_before_extra_split(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            row_budget = (
                MAX_PROMPT_BYTES - PROMPT_PREFIX_BYTES - 1
            ) // len(CHAT_IDS)
            almost_full = self._message(1, "x" * (row_budget - 512))
            gateway.fetches = {
                # A отложил свою первую строку, B израсходовал почти всю
                # первую долю. Без резерва A получил бы лишь half extra.
                CHAT_IDS[0]: [
                    FetchResult(0, [], True),
                    FetchResult(1, [self._message(1, "целая строка")]),
                ],
                CHAT_IDS[1]: [
                    FetchResult(1, [almost_full], True),
                    FetchResult(2, [self._message(2, "хвост")]),
                ],
            }
            transport = FakeTransport(paths, gate(digest_due=True))

            result = await collector_for(paths, gateway, transport).run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            refill_calls = gateway.fetch_calls[2:]
            self.assertEqual([row["chat_id"] for row in refill_calls], CHAT_IDS)
            self.assertGreaterEqual(
                refill_calls[0]["budget"], PROMPT_PREFIX_BYTES + row_budget)
            self.assertEqual(refill_calls[0]["prefix"], [])
            self.assertEqual(refill_calls[1]["prefix"], [almost_full])

    async def test_all_deferred_chats_refill_their_reserved_share_without_extra(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            row_budget = (
                MAX_PROMPT_BYTES - PROMPT_PREFIX_BYTES - 1
            ) // len(CHAT_IDS)
            gateway.fetches = {
                chat_id: [
                    FetchResult(0, [], True),
                    FetchResult(index + 1, [self._message(index + 1, title)]),
                ]
                for index, (chat_id, title) in enumerate(zip(CHAT_IDS, TITLES))
            }
            transport = FakeTransport(paths, gate(digest_due=True))

            result = await collector_for(paths, gateway, transport).run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            refill_calls = gateway.fetch_calls[2:]
            self.assertEqual(len(refill_calls), len(CHAT_IDS))
            self.assertEqual(
                [row["budget"] for row in refill_calls],
                [PROMPT_PREFIX_BYTES + row_budget] * len(CHAT_IDS),
            )
            self.assertLessEqual(
                sum(row["budget"] - PROMPT_PREFIX_BYTES
                    for row in refill_calls) + 1,
                MAX_PROMPT_BYTES - PROMPT_PREFIX_BYTES,
            )

    async def test_second_fetch_failure_never_stages_or_acknowledges_partial_issue(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            gateway = FakeGateway(paths)
            gateway.fetches = {
                CHAT_IDS[0]: [
                    FetchResult(101, [self._message(101, "первая")], True),
                    RuntimeError("refill failed"),
                ],
                CHAT_IDS[1]: FetchResult(200, []),
            }
            transport = FakeTransport(paths, gate(digest_due=True))

            result = await collector_for(paths, gateway, transport).run_once()

            self.assertEqual(result["last_result"], "error")
            self.assertEqual(result["last_error_type"], "RuntimeError")
            self.assertEqual(transport.digest_uploads, [])
            self.assertFalse(paths.pending.exists())
            self.assertFalse(paths.acknowledged.exists())

    async def test_refill_refuses_when_trusted_gate_window_has_closed(self):
        """261: refill не может начать Telegram-запрос после accept_until."""
        class WindowClosingGateway(FakeGateway):
            async def fetch(self, *args, **kwargs):
                result = await super().fetch(*args, **kwargs)
                if len(self.fetch_calls) == 1:
                    clock[0] += 11
                return result

        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            clock = [1_000.0]
            gateway = WindowClosingGateway(paths)
            gateway.fetches = {
                CHAT_IDS[0]: [
                    FetchResult(0, [], True),
                    FetchResult(1, [self._message(1, "не читать")]),
                ],
                CHAT_IDS[1]: FetchResult(0, []),
            }
            transport = FakeTransport(paths, gate(
                digest_due=True,
                server_time="2026-08-04T06:44:50Z",
                prepare_not_before="2026-08-04T08:00:00+03:00",
                accept_until="2026-08-04T09:45:00+03:00",
            ))
            collector = collector_for(paths, gateway, transport)
            collector.monotonic = lambda: clock[0]

            result = await collector.run_once()

            self.assertEqual(result["last_result"], "error")
            self.assertEqual(result["last_error_type"], "RuntimeError")
            self.assertEqual(len(gateway.fetch_calls), 2)
            self.assertEqual(transport.digest_uploads, [])
            self.assertFalse(paths.pending.exists())
            self.assertFalse(paths.acknowledged.exists())

    async def test_real_selector_refills_busy_chat_without_losing_whole_rows(self):
        """Настоящий Telethon selector дочитывает busy+empty до общего лимита."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            busy_id, empty_id = CHAT_IDS
            # Первая строка больше равной доли, но весь чат помещается в
            # общий лимит. Старый selector обрезал бы её ДО refill и признал
            # курсор; quiet чат пуст, поэтому новый проход обязан забрать
            # строку целиком, не создавая второго фонового цикла.
            first_text = "первая целая строка " + "x" * 50_000
            busy_rows = [
                SimpleNamespace(
                    id=1, peer_id=busy_id, message=first_text,
                    date=NOW, sender_id=7, sender=None, post_author=None,
                    entities=None,
                ),
                *[
                SimpleNamespace(
                    id=index, peer_id=busy_id, message=(f"строка-{index} " + "x" * 850),
                    date=NOW, sender_id=7, sender=None, post_author=None, entities=None,
                )
                for index in range(2, 22)
                ],
            ]
            gateway = self._selector_gateway({busy_id: busy_rows, empty_id: []})
            legacy_budget = max(1024, PROMPT_PREFIX_BYTES + (
                MAX_PROMPT_BYTES - PROMPT_PREFIX_BYTES) // len(CHAT_IDS))
            legacy = await gateway.fetch(
                "session", PEERS[0], busy_id, 0, NOW,
                not_before_at=NOW - timedelta(hours=72),
                max_prompt_bytes=legacy_budget, chat_title=TITLES[0],
                defer_oversized_first=True,
            )
            self.assertTrue(legacy.budget_exhausted)
            self.assertEqual(legacy.messages, [])
            self.assertEqual(legacy.through_message_id, 0)
            transport = FakeTransport(paths, gate(digest_due=True))
            digest_calls = []
            collector = collector_for(paths, gateway, transport, digest_calls)

            result = await collector.run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            selected = digest_calls[0][0]
            self.assertEqual(len(selected), 1)
            self.assertEqual(
                [row.message_id for row in selected[0].messages],
                list(range(1, 22)),
            )
            self.assertEqual(selected[0].messages[0].text, first_text)
            self.assertTrue(all(not row.text.endswith("[обрезано]")
                                for row in selected[0].messages))
            rendered = render_digest_prompt(selected)
            self.assertLessEqual(len(rendered.encode("utf-8")), MAX_PROMPT_BYTES)
            payload = transport.digest_uploads[0]
            busy_range = next(row for row in payload["chat_ranges"]
                              if row["chat_id"] == busy_id)
            self.assertEqual(busy_range["through_message_id"], 21)
            self.assertEqual(busy_range["message_count"], 21)

    async def test_real_selector_refills_tail_after_nonempty_prefix(self):
        """Бывший 261: целый хвост идёт после уже выбранных строк."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            busy_id, empty_id = CHAT_IDS
            busy_rows = [
                SimpleNamespace(
                    id=index, peer_id=busy_id,
                    message=f"строка-{index} " + "x" * 850,
                    date=NOW, sender_id=7, sender=None, post_author=None,
                    entities=None,
                )
                for index in range(1, 71)
            ]
            gateway = self._selector_gateway({busy_id: busy_rows, empty_id: []})
            transport = FakeTransport(paths, gate(digest_due=True))
            digest_calls = []

            result = await collector_for(paths, gateway, transport, digest_calls).run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            selected = digest_calls[0][0]
            self.assertEqual(
                [row.message_id for row in selected[0].messages],
                list(range(1, 71)),
            )
            self.assertTrue(all(not row.text.endswith("[обрезано]")
                                for row in selected[0].messages))
            self.assertLessEqual(
                len(render_digest_prompt(selected).encode("utf-8")),
                MAX_PROMPT_BYTES,
            )

    async def test_daily_batch_limit_reports_and_preserves_unsubmitted_tail(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            busy_id, other_busy_id = CHAT_IDS
            rows = [
                SimpleNamespace(id=index, peer_id=busy_id, date=NOW,
                                message=f"marker-{index} " + "x" * 1400,
                                sender_id=7, sender=None, post_author=None,
                                entities=[])
                for index in range(1, 301)
            ]
            second_rows = [SimpleNamespace(**{**vars(row), "peer_id": other_busy_id})
                           for row in rows]
            gateway = self._selector_gateway({busy_id: rows, other_busy_id: second_rows})
            transport = FakeTransport(paths, gate(digest_due=True))
            digest_calls = []
            collector = collector_for(paths, gateway, transport, digest_calls)

            record_digest = collector.digest_function

            async def no_notable_items(chats, model, key, revoked, *rest):
                await record_digest(chats, model, key, revoked, *rest)
                answer = {"chats": [{"chat": chat.title, "topics": []} for chat in chats]}
                return DigestText("Нет важных тем", None, model=model, answer=answer)

            collector.digest_function = no_notable_items
            result = await collector.run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            self.assertEqual(len(digest_calls), 8)
            self.assertEqual({chat.title for chat in digest_calls[1][0]}, set(TITLES))
            payload = transport.digest_uploads[0]
            self.assertNotIn("Достигнут лимит", payload["digest"])
            self.assertTrue(payload["digest"].endswith("\n\nПродолжу в следующем выпуске."))
            self.assertNotIn("continuation", payload)
            for index, title in enumerate(TITLES):
                included = [message.message_id for call in digest_calls
                            for chat in call[0] if chat.title == title for message in chat.messages]
                self.assertLess(len(included), len(rows))
                self.assertEqual(included, list(range(1, len(included) + 1)))
                self.assertEqual(payload["chat_ranges"][index]["through_message_id"], included[-1])

    async def test_daily_input_continues_across_model_batches(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            busy_id, quiet_id = CHAT_IDS
            rows = [
                SimpleNamespace(id=index, peer_id=busy_id, date=NOW,
                                message=f"marker-{index} " + "x" * 1400,
                                sender_id=index, post_author=None,
                                sender=SimpleNamespace(first_name=f"Автор {index}"),
                                entities=[])
                for index in range(1, 151)
            ]
            gateway = self._selector_gateway({busy_id: rows, quiet_id: []})
            transport = FakeTransport(paths, gate(digest_due=True))
            digest_calls = []
            collector = collector_for(paths, gateway, transport, digest_calls)

            record_digest = collector.digest_function

            async def answer_batch(chats, model, key, revoked, *rest):
                await record_digest(chats, model, key, revoked, *rest)
                number = len(digest_calls)
                topics = [] if number == 1 else [{
                    "id": "reused", "title": f"Тема из части {number} от Participant-1",
                    "importance": "high", "refs": [1],
                }]
                usage = {"prompt_tokens": 60, "completion_tokens": 10,
                         "reasoning_tokens": None, "cost": 0 if number == 1 else 2,
                         "upstream_cost": 1 if number == 1 else 0}
                return DigestText("Отдельная шапка", usage, model=model, answer={
                    "chats": [{"chat": chats[0].title, "topics": topics}]
                })

            collector.digest_function = answer_batch
            result = await collector.run_once()

            self.assertEqual(result["last_result"], "uploaded_digest")
            self.assertGreater(len(digest_calls), 1)
            self.assertEqual([
                message.message_id
                for call in digest_calls for chat in call[0] for message in chat.messages
            ], list(range(1, 151)))
            for call in digest_calls:
                self.assertLessEqual(len(render_digest_prompt(call[0]).encode()), MAX_PROMPT_BYTES)
            self.assertEqual(len(transport.digest_uploads), 1)
            payload = transport.digest_uploads[0]
            self.assertNotIn("Отдельная шапка", payload["digest"])
            self.assertEqual(payload["digest"].count("Чаты ·"), 1)
            second_batch = digest_calls[1][0][0]
            self.assertIn(f"{second_batch.link_prefix}/{second_batch.messages[0].message_id}",
                          payload["digest"])
            author_id = second_batch.messages[0].message_id
            self.assertIn(f"Тема из части 2 от Автор {author_id}", payload["digest"])
            self.assertNotIn("Participant-1", payload["digest"])
            self.assertEqual(payload["llm_usage"]["cost"], 1 + 2 * (len(digest_calls) - 1))
            self.assertEqual(payload["llm_usage"]["prompt_tokens"], 60 * len(digest_calls))
            busy_range = payload["chat_ranges"][0]
            self.assertEqual(busy_range["message_count"], 150)
            self.assertEqual(busy_range["through_message_id"], 150)

    def test_render_budget_counts_newline_between_chat_rows_exactly(self):
        first = self._message(1, "первый")
        second = self._message(2, "второй")
        chats = [
            DigestChat(TITLES[0], [first]),
            DigestChat(TITLES[1], [second]),
        ]
        rendered = render_digest_prompt(chats).encode("utf-8")
        expected = (
            PROMPT_PREFIX_BYTES
            + len(message_row_bytes(first, "participant-1", TITLES[0], 1))
            + 1
            + len(message_row_bytes(second, "participant-1", TITLES[1], 2))
        )
        self.assertEqual(len(rendered), expected)
        self.assertLessEqual(len(rendered), MAX_PROMPT_BYTES)


class TestBugSubscriptionAccounting20261221(unittest.IsolatedAsyncioTestCase):
    """Учёт и статус выпуска, собранного по подписке Claude Max (0.3.7).

    Решение Ивана 21.12.2026: порция может идти по подписке. У неё нет счёта
    (cost и upstream_cost null), и это не «неизвестная цена»: в смешанный
    день итог — сумма счетов OpenRouter-порций, а OpenRouter-порция без счёта
    по-прежнему делает его неизвестным. Последний отказ подписки, как отказ
    выпуска, переживает пустые тики и уходит при сбросе и успехе подписки."""

    SUB = "claude-opus-5-5"
    OPUS = "anthropic/claude-opus-5.5"

    @staticmethod
    def usage(cost, upstream_cost, prompt_tokens=60):
        return {"prompt_tokens": prompt_tokens, "completion_tokens": 10,
                "reasoning_tokens": None, "cost": cost, "upstream_cost": upstream_cost}

    async def _batches(self, portion):
        """Выпуск из нескольких порций; `portion(number)` — (model, usage)."""
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            busy_id, quiet_id = CHAT_IDS
            rows = [
                SimpleNamespace(id=index, peer_id=busy_id, date=NOW,
                                message=f"marker-{index} " + "x" * 1400,
                                sender_id=index, post_author=None,
                                sender=SimpleNamespace(first_name=f"Автор {index}"),
                                entities=[])
                for index in range(1, 151)
            ]
            gateway = TestBugDigestFairPromptBudget20260927._selector_gateway(
                {busy_id: rows, quiet_id: []})
            transport = FakeTransport(paths, gate(digest_due=True))
            calls = []
            collector = collector_for(paths, gateway, transport)

            async def answer(chats, *_rest):
                calls.append(chats)
                model, usage = portion(len(calls))
                return DigestText("Шапка", usage, model=model, answer={
                    "chats": [{"chat": chats[0].title, "topics": []}]})

            collector.digest_function = answer
            result = await collector.run_once()
            self.assertEqual(result["last_result"], "uploaded_digest")
            self.assertGreater(len(calls), 2)
            return transport.digest_uploads[0], len(calls)

    async def test_single_subscription_portion_uploads_native_id_and_null_prices(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            transport = FakeTransport(paths, gate(digest_due=True))
            collector = collector_for(paths, FakeGateway(paths), transport)
            usage = self.usage(None, None)

            async def subscription(*_args):
                return DigestText("Общий дайджест", usage, model=self.SUB)

            collector.digest_function = subscription
            result = await collector.run_once()
            self.assertEqual(result["last_result"], "uploaded_digest")
            payload = transport.digest_uploads[-1]
            self.assertEqual(payload["model"], self.SUB)
            self.assertEqual(payload["llm_usage"], usage)
            self.assertNotIn("запасной моделью", payload["digest"])

    async def test_mixed_day_costs_only_the_openrouter_portions(self):
        payload, count = await self._batches(lambda number: (
            (self.SUB, self.usage(None, None)) if number == 1
            else (self.OPUS, self.usage(2, 0))))
        self.assertEqual(payload["model"], "multiple")
        self.assertEqual(payload["llm_usage"]["cost"], 2 * (count - 1))
        self.assertEqual(payload["llm_usage"]["prompt_tokens"], 60 * count)

    async def test_unpriced_openrouter_portion_still_makes_the_total_unknown(self):
        payload, _count = await self._batches(lambda number: (
            (self.SUB, self.usage(None, None)) if number == 1
            else (self.OPUS, self.usage(None, None)) if number == 2
            else (self.OPUS, self.usage(2, 0))))
        self.assertEqual(payload["model"], "multiple")
        self.assertIsNone(payload["llm_usage"]["cost"])

    async def test_all_subscription_portions_have_no_bill(self):
        payload, count = await self._batches(
            lambda number: (self.SUB, self.usage(None, None)))
        self.assertEqual(payload["model"], self.SUB)
        self.assertIsNone(payload["llm_usage"]["cost"])
        self.assertIsNone(payload["llm_usage"]["upstream_cost"])
        self.assertEqual(payload["llm_usage"]["prompt_tokens"], 60 * count)

    class SubscriptionDigest:
        """Как RemoteDigest: счётчик попыток и последний отказ подписки."""

        def __init__(self, outcome, attempted=True):
            self.outcome, self.attempted = outcome, attempted
            self.subscription_attempts = 0
            self.last_subscription_failure = None

        async def __call__(self, chats, model, *_rest):
            if self.attempted:
                self.subscription_attempts += 1
                self.last_subscription_failure = self.outcome
            return DigestText("Общий дайджест", None, model=model)

    FAILURE = {"at": NOW.isoformat(), "label": "subscription_error:daily_limit"}

    async def _issue(self, paths, digest, previous=None):
        collector = collector_for(
            paths, FakeGateway(paths), FakeTransport(paths, gate(digest_due=True)))
        if previous is not None:
            collector._write_status(last_subscription_failure=previous)
        collector.digest_function = digest
        return collector, await collector.run_once()

    async def test_subscription_failure_survives_idle_ticks_and_restarts(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            collector, result = await self._issue(
                paths, self.SubscriptionDigest(self.FAILURE))
            self.assertEqual(result["last_result"], "uploaded_digest")
            self.assertEqual(result["last_subscription_failure"], self.FAILURE)
            idle = collector._write_status(
                last_run_at=NOW.isoformat(), last_result="idle", last_error_type=None)
            self.assertEqual(idle["last_subscription_failure"], self.FAILURE)
            reread = await collector_for(
                paths, FakeGateway(paths), FakeTransport(paths, gate())).public_status()
            self.assertEqual(reread["last_subscription_failure"], self.FAILURE)

    async def test_pass_without_a_subscription_attempt_keeps_the_previous_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            _collector, result = await self._issue(
                paths, self.SubscriptionDigest(None, attempted=False), self.FAILURE)
            self.assertEqual(result["last_result"], "uploaded_digest")
            self.assertEqual(result["last_subscription_failure"], self.FAILURE)

    async def test_subscription_success_reset_and_revocation_clear_the_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            _collector, result = await self._issue(
                paths, self.SubscriptionDigest(None), self.FAILURE)
            self.assertIsNone(result["last_subscription_failure"])
            self.assertIsNone(read_json(paths.status)["last_subscription_failure"])
        exits = {
            "revoke_and_reset": lambda collector: collector.revoke_and_reset(),
            "acknowledge_manual_revocation":
                lambda collector: collector.acknowledge_manual_revocation(),
        }
        for name, finish in exits.items():
            with self.subTest(exit=name), tempfile.TemporaryDirectory() as temporary:
                paths = make_paths(Path(temporary))
                seed_locked(paths, watch_phase="active")
                collector, failed = await self._issue(
                    paths, self.SubscriptionDigest(self.FAILURE))
                self.assertEqual(failed["last_subscription_failure"], self.FAILURE)
                if name == "acknowledge_manual_revocation":
                    atomic_write_json(paths.revocation_warning, {
                        "schema": "sunny.personal-chats.revocation-warning.v1",
                        "warning": "TelegramLogoutUnconfirmed",
                        "created_at": "2026-08-04T05:30:00Z",
                    })
                result = await finish(collector)
                self.assertIsNone(result["last_subscription_failure"])
                later = collector._write_status(last_result="idle", last_error_type=None)
                self.assertIsNone(later["last_subscription_failure"])

    async def test_subscription_route_follows_the_active_v2_consent(self):
        from sunny_digest.settings import CONSENT_SCOPE_SUBSCRIPTION
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            collector = collector_for(
                paths, FakeGateway(paths), FakeTransport(paths, gate()))
            self.assertIs((await collector.public_status())["subscription_route"], False)
            settings = read_json(paths.settings)
            settings["consent"]["scope"] = CONSENT_SCOPE_SUBSCRIPTION
            atomic_write_json(paths.settings, settings)
            self.assertIs((await collector.public_status())["subscription_route"], True)
            collector.clock = lambda: NOW + timedelta(days=2)
            self.assertIs((await collector.public_status())["subscription_route"], False)


class TestBugConsentRouteRenewal20261221(unittest.IsolatedAsyncioTestCase):
    """Продление согласия выбирает маршрут сводки (Umbrel 0.3.7).

    Решение Ивана 21.12.2026: подписку Claude Max включает и выключает только
    продление согласия. Прежний путь (ipc.dispatch, legacy-форма) остаётся V1,
    а возврат на V1 оставляет settings, которые читает логика 0.3.6."""

    async def test_renewal_writes_the_chosen_scope_and_legacy_stays_v1(self):
        from sunny_digest.ipc import dispatch
        from sunny_digest.settings import (
            CONSENT_SCOPE, CONSENT_SCOPE_SUBSCRIPTION, subscription_consented)
        expires = "2026-08-20T00:00:00Z"
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            collector = collector_for(paths, FakeGateway(paths), FakeTransport(paths, gate()))
            original = read_json(paths.settings)
            await collector.renew_consent(expires, scope=CONSENT_SCOPE_SUBSCRIPTION)
            renewed = read_json(paths.settings)
            self.assertEqual(renewed["consent"]["scope"], CONSENT_SCOPE_SUBSCRIPTION)
            self.assertEqual(renewed["consent"]["expires_at"], expires)
            self.assertTrue(subscription_consented(renewed, NOW))
            self.assertIs((await collector.public_status())["subscription_route"], True)

            await dispatch(collector, {"command": "renew_consent", "data": expires})
            legacy = read_json(paths.settings)
            self.assertEqual(legacy["consent"]["scope"], CONSENT_SCOPE)
            self.assertIs((await collector.public_status())["subscription_route"], False)

            await collector.renew_consent(expires, scope=CONSENT_SCOPE_SUBSCRIPTION)
            await collector.renew_consent(expires, scope=CONSENT_SCOPE)
            back = read_json(paths.settings)
            # Логика 0.3.6 принимает ровно буквальный V1 и тот же набор ключей.
            self.assertEqual(back["consent"]["scope"],
                             "selected-groups-daily-text-to-zdr-openrouter-native-mention-"
                             "title-sender-link-snippet-300-durable-sunny-and-telegram-read-acks")
            self.assertEqual(set(back), set(original))
            self.assertEqual(set(back["consent"]), set(original["consent"]))

    async def test_renewal_refuses_a_scope_outside_the_pair(self):
        from sunny_digest.settings import CONSENT_SCOPE
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_paths(Path(temporary))
            seed_locked(paths, watch_phase="active")
            collector = collector_for(paths, FakeGateway(paths), FakeTransport(paths, gate()))
            before = paths.settings.read_bytes()
            for scope in (CONSENT_SCOPE + "-x", "subscription", None):
                with self.subTest(scope=scope), self.assertRaisesRegex(ValueError, "scope"):
                    await collector.renew_consent("2026-08-20T00:00:00Z", scope=scope)
            self.assertEqual(paths.settings.read_bytes(), before)

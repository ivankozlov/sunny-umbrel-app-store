from __future__ import annotations

import asyncio
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from telethon.errors import ChannelForumMissingError
from telethon.tl.types import ForumTopic, ForumTopicDeleted

import sunny_digest.telegram_gateway as gateway_module
from sunny_digest.models import DigestChat, PeerSpec, SelectedMessage
from sunny_digest.prompting import prompt_size, render_digest_prompt
from sunny_digest.mihomo import MIHOMO_SOCKS_HOST, MIHOMO_SOCKS_PORT
from sunny_digest.telegram_gateway import (
    TelethonGateway,
    parse_message_link,
)
from sunny_digest.version import APP_VERSION, MAX_PROMPT_BYTES


CHAT_ID = -1_000_000_100_123
CUTOFF = datetime(2026, 8, 4, 0, 30, tzinfo=timezone.utc)


def message(message_id: int, *, text: str | None = None,
            sent_at: datetime = CUTOFF,
            sender=None, post_author: str | None = None, entities=None):
    return SimpleNamespace(
        id=message_id,
        peer_id=CHAT_ID,
        message=text if text is not None else f"message-{message_id}",
        date=sent_at,
        sender_id=7,
        sender=sender,
        post_author=post_author,
        entities=entities,
    )


class MessageEntityUrl(SimpleNamespace):
    pass


class MessageEntityTextUrl(SimpleNamespace):
    pass


class FakeUtils:
    @staticmethod
    def get_peer_id(peer_id):
        return peer_id


class FakeClient:
    def __init__(self, all_messages, upper_id):
        self.all_messages = all_messages
        self.upper_id = upper_id
        self.get_calls = []
        self.iter_calls = []
        self.raw_calls = []
        self.read_ack_calls = []
        self.connected = False
        self.connect_calls = 0
        self.disconnect_calls = 0
        self.peer_dialogs = []

    async def connect(self):
        self.connect_calls += 1
        self.connected = True

    async def disconnect(self):
        self.disconnect_calls += 1
        self.connected = False

    async def is_user_authorized(self):
        return True

    async def get_messages(self, peer, **kwargs):
        self.get_calls.append((peer, kwargs))
        return [] if self.upper_id is None else [message(self.upper_id)]

    async def __call__(self, request):
        self.raw_calls.append(request)
        if type(request).__name__ == "GetForumTopicsRequest":
            raise ChannelForumMissingError(request)
        return SimpleNamespace(dialogs=self.peer_dialogs)

    async def send_read_acknowledge(self, peer, **kwargs):
        self.read_ack_calls.append((peer, kwargs))
        return True

    def iter_messages(self, peer, **kwargs):
        self.iter_calls.append((peer, kwargs))

        async def rows():
            selected = [
                row for row in self.all_messages
                if kwargs["min_id"] < row.id < kwargs["max_id"]
            ]
            selected.sort(key=lambda row: row.id)
            for row in selected[:kwargs["limit"]]:
                yield row

        return rows()


class GatewayUnderTest(TelethonGateway):
    def __init__(self, client):
        super().__init__(123, "a" * 32, {
            "proxy_type": "socks5", "addr": "127.0.0.1",
            "port": 7891, "rdns": True,
        })
        self.fake_client = client

    def _client(self, _session):
        return self.fake_client

    def _input_peer(self, peer):
        if peer == PeerSpec("channel", 100123, 998877):
            return "exact-input-peer"
        if peer == PeerSpec("chat", 321, None):
            return "exact-legacy-peer"
        raise AssertionError("unexpected peer")

    def _modules(self):
        return (None, FakeUtils, None, None, None, None, None)

    def _peer_dialog_modules(self):
        class InputDialogPeer:
            def __init__(self, peer):
                self.peer = peer

        class GetPeerDialogsRequest:
            def __init__(self, peers):
                self.peers = peers

        return InputDialogPeer, GetPeerDialogsRequest


class QrClient:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.session = SimpleNamespace(save=lambda: "qr-candidate")
        self._updates_queue = asyncio.Queue()
        self.connect = AsyncMock()
        self.disconnect = AsyncMock()
        self._switch_dc = AsyncMock()
        self._on_login = AsyncMock()
        self.requests = []

    async def __call__(self, request):
        self.requests.append(request)
        value = next(self.responses)
        if isinstance(value, BaseException):
            raise value
        return value


class TestBugQrRecoveryGateway20261218(unittest.IsolatedAsyncioTestCase):
    """763: QR recovery reads only the login-token notification, not updates."""

    def gateway(self, client):
        gateway = TelethonGateway(123, "a" * 32, {
            "proxy_type": "socks5", "addr": "127.0.0.1",
            "port": 7891, "rdns": True,
        })
        gateway.qr_clients = 0
        def make_client():
            gateway.qr_clients += 1
            return client
        gateway._qr_client = make_client
        return gateway

    @staticmethod
    def token(*, seconds=30):
        from telethon import types
        return types.auth.LoginToken(
            expires=datetime.now(timezone.utc) + timedelta(seconds=seconds), token=b"qr-token")

    @staticmethod
    def success():
        from telethon import types
        return types.auth.LoginTokenSuccess(types.auth.Authorization(types.User(id=7)))

    async def test_accepts_only_login_token_from_supported_envelopes(self):
        from telethon import functions, types
        wrappers = (
            types.UpdateShort(types.UpdateLoginToken(), None),
            types.Updates([types.UpdateLoginToken()], [], [], None, 1),
            types.UpdatesCombined([types.UpdateLoginToken()], [], [], None, 1, 2),
        )
        for update in wrappers:
            with self.subTest(wrapper=type(update).__name__):
                client = QrClient([self.token(), self.success()])
                await client._updates_queue.put(object())
                await client._updates_queue.put(update)
                shown = []
                gateway = self.gateway(client)
                result = await gateway.authorize_qr(
                    lambda *args: shown.append(args), lambda: None)
                self.assertEqual(result, ("qr-candidate", False))
                self.assertEqual(gateway.qr_clients, 1)
                self.assertEqual(len(client.requests), 2)
                self.assertTrue(all(isinstance(row, functions.auth.ExportLoginTokenRequest)
                                    for row in client.requests))
                self.assertEqual(shown[0][1], "tg://login?token=cXItdG9rZW4")
                self.assertEqual(shown[-1], ("qr-candidate", None, None))
                client._on_login.assert_awaited_once()
                client.disconnect.assert_awaited_once()

    async def test_migration_imports_token_and_clears_current_qr(self):
        from telethon import functions, types
        client = QrClient([
            self.token(),
            types.auth.LoginTokenMigrateTo(5, b"migrated"),
            self.success(),
        ])
        await client._updates_queue.put(types.UpdateLoginToken())
        shown = []
        self.assertEqual(await self.gateway(client).authorize_qr(
            lambda *args: shown.append(args), lambda: None), ("qr-candidate", False))
        self.assertEqual([type(row) for row in client.requests], [
            functions.auth.ExportLoginTokenRequest,
            functions.auth.ExportLoginTokenRequest,
            functions.auth.ImportLoginTokenRequest,
        ])
        client._switch_dc.assert_awaited_once_with(5)
        self.assertEqual(shown[1], ("qr-candidate", None, None))
        self.assertEqual(shown[-1], ("qr-candidate", None, None))

    async def test_2fa_returns_current_session_and_timeout_and_cancel_cleanup(self):
        from telethon import types
        from telethon.errors import SessionPasswordNeededError

        client = QrClient([self.token(), SessionPasswordNeededError(request=None)])
        await client._updates_queue.put(types.UpdateLoginToken())
        shown = []
        self.assertEqual(await self.gateway(client).authorize_qr(
            lambda *args: shown.append(args), lambda: None), ("qr-candidate", True))
        self.assertEqual(shown[-1], ("qr-candidate", None, None))

        timeout_client = QrClient([self.token(seconds=0.01)])
        timeout_shown = []
        with self.assertRaises(TimeoutError):
            await self.gateway(timeout_client).authorize_qr(
                lambda *args: timeout_shown.append(args), lambda: None)
        self.assertEqual(timeout_shown[-1], ("qr-candidate", None, None))
        timeout_client.disconnect.assert_awaited_once()

        cancelled_client = QrClient([self.token()])
        shown = []
        task = asyncio.create_task(self.gateway(cancelled_client).authorize_qr(
            lambda *args: shown.append(args), lambda: None))
        await asyncio.sleep(0)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(shown[-1], ("qr-candidate", None, None))
        cancelled_client.disconnect.assert_awaited_once()

    async def test_real_qr_client_sends_export_without_invoke_without_updates(self):
        """Real update queue, switch_dc and serialization, offline MTProto."""
        from telethon import errors, functions, types
        from telethon.sessions import StringSession
        gateway = TelethonGateway(123, "a" * 32, {
            "proxy_type": "socks5", "addr": "127.0.0.1",
            "port": 7891, "rdns": True,
        })
        client = gateway._qr_client()
        sent = []
        shown = []

        async def connect(_connection):
            client._sender.auth_key.key = bytes([client.session.dc_id]) * 256
            return True

        async def send(request, **_):
            current = request
            while hasattr(current, "query"):
                self.assertNotIsInstance(current, functions.InvokeWithoutUpdatesRequest)
                current = current.query
            if isinstance(current, functions.help.GetConfigRequest):
                return None
            if isinstance(current, functions.users.GetUsersRequest):
                raise errors.AuthKeyUnregisteredError(request=current)
            sent.append(type(current))
            if isinstance(current, functions.auth.ExportLoginTokenRequest):
                if len(sent) == 1:
                    await client._sender._handle_update(SimpleNamespace(obj=types.UpdateShort(
                        types.UpdateLoginToken(), datetime.now(timezone.utc))))
                    return self.token()
                self.assertIsNone(shown[-1][1])  # scan already hid the code
                return types.auth.LoginTokenMigrateTo(5, b"migrated")
            if isinstance(current, functions.auth.ImportLoginTokenRequest):
                self.assertEqual(current.token, b"migrated")
                raise errors.SessionPasswordNeededError(request=current)
            self.fail(f"unexpected Telegram RPC {type(current).__name__}")

        client._sender.connect = connect
        client._sender.send = send
        client._get_dc = AsyncMock(return_value=SimpleNamespace(
            id=5, ip_address="192.0.2.5", port=443))
        with patch.object(gateway, "_qr_client", return_value=client):
            session, password = await asyncio.wait_for(gateway.authorize_qr(
                lambda *args: shown.append(args), lambda: None), timeout=5)
        self.assertTrue(password)
        self.assertEqual(StringSession(session).dc_id, 5)
        self.assertNotEqual(shown[0][0], session)
        self.assertEqual(shown[-1], (session, None, None))
        self.assertEqual(sent, [functions.auth.ExportLoginTokenRequest] * 2
                         + [functions.auth.ImportLoginTokenRequest])

    async def test_clear_callback_error_still_disconnects(self):
        from telethon import types
        client = QrClient([self.token(), self.success()])
        await client._updates_queue.put(types.UpdateLoginToken())

        def show(_session, url, _expires):
            if url is None:
                raise RuntimeError("clear failed")

        with self.assertRaisesRegex(RuntimeError, "clear failed"):
            await self.gateway(client).authorize_qr(show, lambda: None)
        client.disconnect.assert_awaited_once()


class TestBugDigestMaterialLinks20260914(unittest.IsolatedAsyncioTestCase):
    """235: прямые ссылки должны переживать суточное удаление сообщений TNN."""

    async def test_fetch_keeps_visible_and_hidden_links_using_original_utf16_offsets(self):
        url = "https://example.org/статья?q=1&x=2#раздел"
        prefix = "  📰 Читать: "
        text = prefix + url + " и подробности"
        client = FakeClient([message(1, text=text, entities=[
            MessageEntityUrl(offset=len(prefix.encode("utf-16-le")) // 2,
                             length=len(url.encode("utf-16-le")) // 2),
            MessageEntityTextUrl(offset=0, length=2, url="https://example.net/paper"),
            MessageEntityTextUrl(offset=0, length=2, url=url),
        ])], upper_id=1)
        result = await GatewayUnderTest(client).fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID, 0, CUTOFF)
        self.assertEqual(result.messages[0].material_urls,
                         (url, "https://example.net/paper"))
        self.assertEqual(result.messages[0].text, text.strip())
        self.assertEqual(len(client.get_calls), 1)
        self.assertEqual(len(client.iter_calls), 1)
        self.assertEqual(client.raw_calls, [])

    async def test_fetch_rejects_non_http_and_malformed_links(self):
        bad = ["javascript:alert(1)", "tg://user?id=123", "file:///tmp/x",
               "https://user:pass@example.org/", "https://example.org/\nspoof",
               "https://example.org/\u202espoof", "https://", "https://[broken",
               "https://example.org:wrong/"]
        text = "example.org/paper"
        client = FakeClient([message(1, text=text, entities=[
            *[MessageEntityTextUrl(url=url) for url in bad],
            MessageEntityUrl(offset=0, length=len(text)),
            MessageEntityUrl(offset=-1, length=2),
            MessageEntityUrl(offset=0, length=1000),
        ])], upper_id=1)
        result = await GatewayUnderTest(client).fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID, 0, CUTOFF)
        self.assertEqual(result.messages[0].material_urls,
                         ("https://example.org/paper",))

    async def test_truncated_message_keeps_materials_and_counts_prompt_metadata(self):
        url = "https://example.net/paper"
        client = FakeClient([message(1, text="Статья " * 5000, entities=[
            MessageEntityTextUrl(url=url),
        ])], upper_id=1)
        budget = prompt_size([]) + 1000
        result = await GatewayUnderTest(client).fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID, 0, CUTOFF,
            max_prompt_bytes=budget)
        selected = result.messages[0]
        self.assertTrue(selected.text.endswith("[обрезано]"))
        self.assertEqual(selected.material_urls, (url,))
        self.assertLessEqual(prompt_size(result.messages), budget)
        rendered = render_digest_prompt([DigestChat("TNN", result.messages)])
        self.assertIn('"materials":[{"i":1,"label":', rendered)
        self.assertNotIn(url, rendered)


class TestBugTelegramMessageLinks20260811(unittest.IsolatedAsyncioTestCase):
    def test_every_real_telethon_client_has_mandatory_loopback_socks(self):
        calls = []

        class TelegramClient:
            def __init__(self, *args, **kwargs):
                calls.append((args, kwargs))

        class StringSession:
            def __init__(self, value):
                self.value = value

        gateway = TelethonGateway(12345, "a" * 32, {
            "proxy_type": "socks5", "addr": MIHOMO_SOCKS_HOST,
            "port": MIHOMO_SOCKS_PORT, "rdns": True,
        })
        gateway._modules = lambda: (
            TelegramClient, None, None, StringSession, None, None, None)

        gateway._client("session")
        gateway._qr_client()

        self.assertEqual([args[0].value for args, _ in calls], ["session", ""])
        self.assertEqual([kwargs["receive_updates"] for _, kwargs in calls], [False, True])
        for _, kwargs in calls:
            self.assertEqual(kwargs["proxy"], {
                "proxy_type": "socks5",
                "addr": MIHOMO_SOCKS_HOST,
                "port": MIHOMO_SOCKS_PORT,
                "rdns": True,
            })
            self.assertEqual(kwargs["app_version"], APP_VERSION)
            self.assertNotIn("local_addr", kwargs)

    def test_parses_official_public_private_and_forum_links(self):
        self.assertEqual(
            parse_message_link("https://t.me/c/1234567890/42"),
            ("channel", 1234567890),
        )
        self.assertEqual(
            parse_message_link(
                "https://t.me/c/1234567890/7/42?single"),
            ("channel", 1234567890),
        )
        self.assertEqual(
            parse_message_link("https://telegram.me/Example_Group/42?thread=7"),
            ("username", "example_group"),
        )
        self.assertEqual(
            parse_message_link("https://t.me/Example_Group/7/42"),
            ("username", "example_group"),
        )
        self.assertEqual(
            parse_message_link(
                "https://t.me/x/42?single&t=1h23m10s&task=3&option=0JrQvtGC#ignored"),
            ("username", "x"),
        )

    def test_rejects_non_message_spoofed_and_ambiguous_links(self):
        invalid = (
            "http://t.me/c/123/42",
            "https://t.me.evil.example/c/123/42",
            "https://www.t.me/c/123/42",
            "https://t.me./c/123/42",
            "https://ｔ.me/c/123/42",
            "https://user@t.me/c/123/42",
            "https://t.me\\@evil.example/c/123/42",
            "https://t.me:443/c/123/42",
            "https://t.me/+invite",
            "https://t.me/joinchat/invite",
            "https://t.me/c/123",
            "https://t.me/c/123/0",
            "https://t.me/c/0123/42",
            "https://t.me/c/123/042",
            "https://t.me/C/123/42",
            "https://t.me/c/123/2147483648",
            "https://t.me/c/123/1/2/3",
            "https://t.me/example_group",
            "https://t.me/example_group/not-a-message",
            "https://t.me/example_group/42?start=payload",
            "https://t.me/example_group/42?comment=9",
            "https://t.me/example_group/42?single&single",
            "https://t.me/example_group/42?&&",
            "https://t.me/example_group/7/42?thread=7",
            "https://t.me/example_group/42?thread=0",
            "https://t.me/example_group/42?t=1:234",
            "https://t.me/example_group/42?task=0",
            "https://t.me/example_group/42?option=__8",
            "https://t.me/example_group/%34%32",
            "https://t.me/example_group/%2F42",
            "https://t.me/example_group/s/42",
            "https://t.me/share/url?url=https://example.com",
            "https://t.me/boost/example_group",
            "https://t.me/contact/12345",
            "https://t.me/giftcode/12345",
            "https://t.me/call/12345",
            "https://t.me/m/12345",
            "tg://resolve?domain=example_group&post=42",
        )
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(ValueError):
                parse_message_link(value)

    async def test_resolves_only_accessible_groups_without_fetching_linked_messages(self):
        class InputPeerChannel:
            def __init__(self, channel_id, access_hash):
                self.channel_id = channel_id
                self.access_hash = access_hash

        class InputPeerChat:
            def __init__(self, chat_id):
                self.chat_id = chat_id

        class InputPeerUser:
            pass

        class ResolveUtils:
            @staticmethod
            def get_input_peer(entity):
                return entity.input_peer

        class ResolveClient:
            def __init__(self):
                self.connect_calls = 0
                self.disconnect_calls = 0
                self.iter_calls = []
                self.dialogs = [
                    SimpleNamespace(
                        id=-(1_000_000_000_000 + 1234567890),
                        name="Приватная группа",
                        is_group=True,
                        entity=SimpleNamespace(
                            username=None,
                            usernames=[],
                            input_peer=InputPeerChannel(1234567890, 11),
                        ),
                    ),
                    SimpleNamespace(
                        id=-(1_000_000_000_000 + 777),
                        name="Публичная группа",
                        is_group=True,
                        entity=SimpleNamespace(
                            username="Primary_Name",
                            usernames=[
                                SimpleNamespace(username="Alias_Name", active=True),
                                SimpleNamespace(username="Old_Name", active=False),
                            ],
                            input_peer=InputPeerChannel(777, 22),
                        ),
                    ),
                    SimpleNamespace(
                        id=-(1_000_000_000_000 + 888),
                        name="Broadcast channel",
                        is_group=False,
                        entity=SimpleNamespace(
                            username="broadcast",
                            usernames=[],
                            input_peer=InputPeerChannel(888, 33),
                        ),
                    ),
                    SimpleNamespace(
                        id=-(1_000_000_000_000 + 999),
                        name="Left group",
                        is_group=True,
                        entity=SimpleNamespace(
                            username="left_group",
                            usernames=[],
                            left=True,
                            input_peer=InputPeerChannel(999, 44),
                        ),
                    ),
                ]

            async def connect(self):
                self.connect_calls += 1

            async def disconnect(self):
                self.disconnect_calls += 1

            async def is_user_authorized(self):
                return True

            def iter_dialogs(self, **kwargs):
                self.iter_calls.append(kwargs)

                async def rows():
                    for row in self.dialogs:
                        yield row

                return rows()

        class ResolveGateway(TelethonGateway):
            def __init__(self, client):
                super().__init__(123, "a" * 32, {
                    "proxy_type": "socks5", "addr": "127.0.0.1",
                    "port": 7891, "rdns": True,
                })
                self.client = client

            def _client(self, _session):
                return self.client

            def _modules(self):
                return (
                    None, ResolveUtils, None, None,
                    InputPeerChannel, InputPeerChat, InputPeerUser,
                )

        client = ResolveClient()
        gateway = ResolveGateway(client)
        selected = await gateway.resolve_message_links("session", [
            "https://t.me/c/1234567890/42",
            "https://t.me/Alias_Name/7/43",
        ])
        self.assertEqual(
            [(row.chat_id, row.title) for row in selected],
            [
                (-(1_000_000_000_000 + 1234567890), "Приватная группа"),
                (-(1_000_000_000_000 + 777), "Публичная группа"),
            ],
        )
        self.assertEqual(client.iter_calls, [{"limit": 500}])
        self.assertEqual(client.connect_calls, 1)
        self.assertEqual(client.disconnect_calls, 1)

        with self.assertRaisesRegex(ValueError, "same Telegram group"):
            await gateway.resolve_message_links("session", [
                "https://t.me/Primary_Name/42",
                "https://t.me/c/777/43",
            ])
        with self.assertRaisesRegex(ValueError, "accessible group"):
            await gateway.resolve_message_links(
                "session", ["https://t.me/broadcast/42"])
        with self.assertRaisesRegex(ValueError, "accessible group"):
            await gateway.resolve_message_links(
                "session", ["https://t.me/Old_Name/42"])
        with self.assertRaisesRegex(ValueError, "accessible group"):
            await gateway.resolve_message_links(
                "session", ["https://t.me/left_group/42"])


class TelegramFetchTests(unittest.IsolatedAsyncioTestCase):
    async def test_boundary_cursor_is_exact_peer_and_strictly_before_boundary(self):
        client = FakeClient([], upper_id=5)
        gateway = GatewayUnderTest(client)
        boundary = CUTOFF.replace(second=1)
        self.assertEqual(
            await gateway.boundary_cursor(
                "session", PeerSpec("channel", 100123, 998877), boundary),
            5,
        )
        # Граница приходит снаружи и уходит в запрос как есть: вычитать
        # ретроспективу здесь больше нечего — её считает выпуск.
        self.assertEqual(
            client.get_calls[0][1], {"limit": 1, "offset_date": boundary})
        with self.assertRaisesRegex(RuntimeError, "not before the lookback boundary"):
            await gateway.boundary_cursor(
                "session", PeerSpec("channel", 100123, 998877), CUTOFF)
        client.upper_id = 6
        original = client.get_messages

        async def wrong_peer(peer, **kwargs):
            rows = await original(peer, **kwargs)
            rows[0].peer_id = -999
            return rows

        client.get_messages = wrong_peer
        with self.assertRaisesRegex(RuntimeError, "unexpected peer"):
            await gateway.boundary_cursor(
                "session", PeerSpec("channel", 100123, 998877), boundary)

    async def test_cursor_zero_uses_explicit_cutoff_id_window(self):
        client = FakeClient([message(i) for i in range(1, 8)], upper_id=5)
        gateway = GatewayUnderTest(client)
        result = await gateway.fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID, 0, CUTOFF)
        self.assertEqual([row.message_id for row in result.messages], [1, 2, 3, 4, 5])
        self.assertEqual(result.through_message_id, 5)
        self.assertEqual(client.get_calls[0][1], {"limit": 1, "offset_date": CUTOFF})
        self.assertEqual(client.iter_calls[0][1], {
            "min_id": 0, "max_id": 6, "reverse": True,
            "limit": None,
        })
        self.assertNotIn("offset_date", client.iter_calls[0][1])

    async def test_fetch_keeps_sanitized_sender_name_for_local_rendering(self):
        sender = SimpleNamespace(
            first_name=" Алиса\n", last_name="Иванова\u202e",
            title=None, username="alice",
        )
        client = FakeClient([
            message(1, sender=sender),
            message(2, sender=None),
        ], upper_id=2)
        result = await GatewayUnderTest(client).fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID,
            0, CUTOFF,
        )
        self.assertEqual(result.messages[0].sender_name, "Алиса Иванова")
        self.assertIsNone(result.messages[1].sender_name)

    async def test_messages_after_cutoff_are_not_viewed(self):
        client = FakeClient([message(i) for i in range(1, 8)], upper_id=5)
        gateway = GatewayUnderTest(client)
        result = await gateway.fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID, 3, CUTOFF)
        self.assertEqual([row.message_id for row in result.messages], [4, 5])
        self.assertEqual(result.through_message_id, 5)

    async def test_scan_reaches_text_beyond_thousand_empty_rows(self):
        total = 1005
        rows = [message(i, text="") for i in range(1, total)]
        rows.append(message(total, text="daily tail"))
        rows.append(message(total + 1, text="after cutoff"))
        client = FakeClient(rows, upper_id=total)
        gateway = GatewayUnderTest(client)
        result = await gateway.fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID, 0, CUTOFF)
        self.assertEqual([row.message_id for row in result.messages], [total])
        self.assertEqual(result.through_message_id, total)
        self.assertFalse(result.budget_exhausted)

    async def test_no_message_at_cutoff_does_not_iterate(self):
        client = FakeClient([], upper_id=None)
        gateway = GatewayUnderTest(client)
        result = await gateway.fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID, 10, CUTOFF)
        self.assertEqual(result.through_message_id, 10)
        self.assertEqual(result.messages, [])
        self.assertEqual(client.iter_calls, [])

    async def test_prompt_budget_stops_before_unincluded_text_and_resumes(self):
        rows = [message(i, text="я" * 4096) for i in range(1, 40)]
        client = FakeClient(rows, upper_id=39)
        gateway = GatewayUnderTest(client)
        first = await gateway.fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID, 0, CUTOFF)
        self.assertGreater(len(first.messages), 0)
        self.assertLess(first.through_message_id, 39)
        self.assertLessEqual(prompt_size(first.messages), MAX_PROMPT_BYTES)

        second = await gateway.fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID,
            first.through_message_id, CUTOFF)
        self.assertEqual(second.messages[0].message_id, first.through_message_id + 1)
        self.assertLessEqual(prompt_size(second.messages), MAX_PROMPT_BYTES)

    async def test_one_oversized_row_is_deterministically_truncated(self):
        sender = SimpleNamespace(
            first_name="Алиса", last_name=None, title=None, username="alice")
        client = FakeClient([
            message(1, text="я" * 100_000, sender=sender)
        ], upper_id=1)
        gateway = GatewayUnderTest(client)
        result = await gateway.fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID, 0, CUTOFF)
        self.assertEqual(result.through_message_id, 1)
        self.assertEqual(len(result.messages), 1)
        self.assertTrue(result.messages[0].text.endswith("[обрезано]"))
        self.assertEqual(result.messages[0].sender_name, "Алиса")
        self.assertLessEqual(prompt_size(result.messages), MAX_PROMPT_BYTES)

    async def test_per_chat_prompt_budget_stops_before_omitted_text(self):
        # Бюджет чата считается вместе с инструкцией промпта, поэтому
        # отсчитываем его ОТ неё: иначе тест ломается каждый раз, когда
        # инструкция меняется, и выглядит это как поломка бюджета.
        budget = prompt_size([]) + 2_000
        rows = [message(i, text="я" * 500) for i in range(1, 8)]
        client = FakeClient(rows, upper_id=7)
        gateway = GatewayUnderTest(client)
        result = await gateway.fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID,
            0, CUTOFF, max_prompt_bytes=budget,
        )
        self.assertGreater(len(result.messages), 0)
        self.assertLess(result.through_message_id, 7)
        self.assertLessEqual(prompt_size(result.messages), budget)
        with self.assertRaisesRegex(ValueError, "prompt budget"):
            await gateway.fetch(
                "session", PeerSpec("channel", 100123, 998877), CHAT_ID,
                0, CUTOFF, max_prompt_bytes=MAX_PROMPT_BYTES + 1,
            )
        self.assertFalse(client.connected)

    async def test_long_titles_are_counted_byte_identically_in_combined_budget(self):
        title = "Ч" * 160
        budget = MAX_PROMPT_BYTES // 2
        rows = [message(i, text="данные " * 300) for i in range(1, 100)]
        first = await GatewayUnderTest(FakeClient(rows, upper_id=99)).fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID, 0,
            CUTOFF, max_prompt_bytes=budget, chat_title=title,
        )
        second = await GatewayUnderTest(FakeClient(rows, upper_id=99)).fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID, 0,
            CUTOFF, max_prompt_bytes=budget, chat_title=title,
        )
        self.assertLessEqual(prompt_size(first.messages, title), budget)
        combined = render_digest_prompt([
            DigestChat(title, first.messages), DigestChat(title, second.messages),
        ])
        self.assertLessEqual(len(combined.encode("utf-8")), MAX_PROMPT_BYTES)


class TelegramMonitorTests(unittest.IsolatedAsyncioTestCase):
    async def test_authorization_probe_reads_no_dialogs_messages_or_peers(self):
        client = FakeClient([], upper_id=None)
        await GatewayUnderTest(client).probe_authorization("session")
        self.assertEqual(client.connect_calls, 1)
        self.assertEqual(client.disconnect_calls, 1)
        self.assertEqual(client.get_calls, [])
        self.assertEqual(client.iter_calls, [])
        self.assertEqual(client.raw_calls, [])
        self.assertEqual(client.read_ack_calls, [])

    async def test_unauthorized_probe_disconnects_and_returns_false(self):
        class UnauthorizedClient(FakeClient):
            async def is_user_authorized(self):
                return False

        client = UnauthorizedClient([], upper_id=None)
        self.assertFalse(
            await GatewayUnderTest(client).probe_authorization("session"))
        self.assertEqual(client.disconnect_calls, 1)
        self.assertEqual(client.get_calls, [])
        self.assertEqual(client.iter_calls, [])

    async def test_snapshot_tops_uses_only_exact_peer_dialog_request(self):
        client = FakeClient([], upper_id=None)
        client.peer_dialogs = [
            SimpleNamespace(peer=CHAT_ID, top_message=42),
            SimpleNamespace(peer=-321, top_message=7),
        ]
        gateway = GatewayUnderTest(client)
        tops = await gateway.snapshot_tops("session", [
            (CHAT_ID, PeerSpec("channel", 100123, 998877)),
            (-321, PeerSpec("chat", 321, None)),
        ])
        self.assertEqual(tops, {CHAT_ID: 42, -321: 7})
        self.assertEqual(len(client.raw_calls), 1)
        self.assertEqual(
            [item.peer for item in client.raw_calls[0].peers],
            ["exact-input-peer", "exact-legacy-peer"],
        )
        self.assertEqual(client.get_calls, [])
        self.assertEqual(client.iter_calls, [])

    async def test_snapshot_tops_fails_closed_on_missing_or_unexpected_peer(self):
        client = FakeClient([], upper_id=None)
        gateway = GatewayUnderTest(client)
        selected = [(CHAT_ID, PeerSpec("channel", 100123, 998877))]
        with self.assertRaisesRegex(RuntimeError, "exact selected peer set"):
            await gateway.snapshot_tops("session", selected)
        client.peer_dialogs = [SimpleNamespace(peer=-999, top_message=42)]
        with self.assertRaisesRegex(RuntimeError, "unexpected peer"):
            await gateway.snapshot_tops("session", selected)

    async def test_exact_read_ack_uses_max_id_and_keeps_mention_badges(self):
        """13.09.2026: упоминания больше не доставляются, и «@» обязан
        остаться, пока Иван не откроет чат сам. Проверяем батчевый путь —
        им пользуются и baseline-активация, и утренняя пометка."""
        client = FakeClient([], upper_id=None)
        gateway = GatewayUnderTest(client)
        await gateway.acknowledge_read(
            "session", PeerSpec("channel", 100123, 998877), 42)
        succeeded, failed, incomplete = await gateway.acknowledge_reads("session", [
            (-321, PeerSpec("chat", 321, None), 7),
        ])
        self.assertEqual((succeeded, failed, incomplete), ([-321], [], []))
        self.assertEqual(client.read_ack_calls, [
            ("exact-input-peer", {"max_id": 42, "clear_mentions": False}),
            ("exact-legacy-peer", {"max_id": 7, "clear_mentions": False}),
        ])

    async def test_ten_chat_morning_pass_uses_one_snapshot_and_one_read_connection(self):
        class MultiClient(FakeClient):
            async def __call__(self, request):
                self.raw_calls.append(request)
                requested = request.peers[0].peer
                return SimpleNamespace(dialogs=[
                    SimpleNamespace(peer=requested, top_message=0),
                ])

        class MultiGateway(GatewayUnderTest):
            def _input_peer(self, peer):
                return peer.telegram_chat_id()

        client = MultiClient([], upper_id=None)
        gateway = MultiGateway(client)
        selected = [
            (-index, PeerSpec("chat", index, None))
            for index in range(10, 0, -1)
        ]
        tops, failed = await gateway.snapshot_peer_tops("session", selected)
        self.assertEqual(failed, [])
        self.assertEqual(len(tops), 10)
        acknowledgements = [
            (chat_id, peer, tops[chat_id]) for chat_id, peer in selected
        ]
        succeeded, failed, incomplete = await gateway.acknowledge_reads(
            "session", acknowledgements)
        self.assertEqual(succeeded, [row[0] for row in selected])
        self.assertEqual(failed, [])
        self.assertEqual(client.connect_calls, 2)
        self.assertEqual(client.disconnect_calls, 2)


class TestBugPeerTimeoutIsolation20260814(unittest.IsolatedAsyncioTestCase):
    """One hanging peer must become a local failure, not cancel the whole batch."""

    async def test_hung_first_read_ack_does_not_block_second(self):
        class IsolatingClient(FakeClient):
            async def send_read_acknowledge(self, peer, **kwargs):
                self.read_ack_calls.append((peer, kwargs))
                if peer == -2:
                    await asyncio.Event().wait()
                return True

        class MultiGateway(GatewayUnderTest):
            def _input_peer(self, peer):
                return peer.telegram_chat_id()

        client = IsolatingClient([], upper_id=None)
        with patch(
                "sunny_digest.telegram_gateway.PEER_OPERATION_TIMEOUT_S", 0.01):
            succeeded, failed, incomplete = await MultiGateway(client).acknowledge_reads(
                "session", [
                    (-2, PeerSpec("chat", 2, None), 20),
                    (-1, PeerSpec("chat", 1, None), 10),
                ],
            )

        self.assertEqual(succeeded, [-1])
        self.assertEqual(failed, [-2])
        self.assertEqual([row[0] for row in client.read_ack_calls], [-2, -1])
        self.assertEqual(client.connect_calls, 1)
        self.assertEqual(client.disconnect_calls, 1)

    async def test_many_hung_read_acks_cannot_starve_healthy_tail(self):
        class IsolatingClient(FakeClient):
            def __init__(self):
                super().__init__([], upper_id=None)
                self.active = 0
                self.max_active = 0
                self.hung_started = asyncio.Event()
                self.hung_started_count = 0
                self.healthy_tail_done = asyncio.Event()
                self.healthy_tail_count = 0

            async def send_read_acknowledge(self, peer, **kwargs):
                self.read_ack_calls.append((peer, kwargs))
                self.active += 1
                self.max_active = max(self.max_active, self.active)
                try:
                    if peer <= -5:
                        self.hung_started_count += 1
                        if self.hung_started_count == gateway_module.PEER_OPERATION_CONCURRENCY:
                            self.hung_started.set()
                        await asyncio.Event().wait()
                    self.healthy_tail_count += 1
                    if self.healthy_tail_count == 4:
                        self.healthy_tail_done.set()
                    return True
                finally:
                    self.active -= 1

        class MultiGateway(GatewayUnderTest):
            def _input_peer(self, peer):
                return peer.telegram_chat_id()

        targets = [
            (-index, PeerSpec("chat", index, None), index)
            for index in range(16, 0, -1)
        ]
        client = IsolatingClient()
        with patch(
                "sunny_digest.telegram_gateway.PEER_OPERATION_TIMEOUT_S", 0.02):
            operation = asyncio.create_task(
                MultiGateway(client).acknowledge_reads("session", targets))
            try:
                # Это не измерение wall clock: под полной suite 150 мс зависели
                # от планировщика, а не от gateway. Барьеры доказывают первую
                # параллельную волну и healthy tail; секунда только аварийно
                # ограничивает зависший регресс. Настоящий RPC hang остаётся
                # здесь, а не имитируется исключением клиента.
                await asyncio.wait_for(client.hung_started.wait(), timeout=1)
                self.assertEqual(client.max_active, 4)
                await asyncio.wait_for(client.healthy_tail_done.wait(), timeout=1)
                succeeded, failed, incomplete = await asyncio.wait_for(operation, timeout=1)
            finally:
                if not operation.done():
                    operation.cancel()
                    await asyncio.gather(operation, return_exceptions=True)

        self.assertEqual(failed, list(range(-16, -4)))
        self.assertEqual(succeeded, [-4, -3, -2, -1])
        self.assertEqual(client.max_active, 4)
        self.assertEqual(client.disconnect_calls, 1)

    async def test_cancelled_ack_batch_joins_siblings_before_disconnect(self):
        class CancellingClient(FakeClient):
            def __init__(self):
                super().__init__([], upper_id=None)
                self.started = asyncio.Event()
                self.started_count = 0
                self.cancelled = []

            async def send_read_acknowledge(self, peer, **kwargs):
                self.read_ack_calls.append((peer, kwargs))
                self.started_count += 1
                if self.started_count == 2:
                    self.started.set()
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    self.cancelled.append(peer)
                    raise

        class MultiGateway(GatewayUnderTest):
            def _input_peer(self, peer):
                return peer.telegram_chat_id()

        client = CancellingClient()
        task = asyncio.create_task(MultiGateway(client).acknowledge_reads(
            "session", [
                (-2, PeerSpec("chat", 2, None), 20),
                (-1, PeerSpec("chat", 1, None), 10),
            ],
        ))
        await asyncio.wait_for(client.started.wait(), timeout=0.1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task

        self.assertEqual(sorted(client.cancelled), [-2, -1])
        self.assertEqual(client.disconnect_calls, 1)


class TestBugTrustedLookback20260810(unittest.IsolatedAsyncioTestCase):
    """The first fetch excludes rows older than the trusted 72-hour boundary."""

    async def test_first_fetch_excludes_before_boundary_and_includes_boundary(self):
        boundary = CUTOFF - timedelta(hours=72)
        rows = [
            message(5, sent_at=boundary - timedelta(seconds=1)),
            message(6, sent_at=boundary - timedelta(microseconds=1)),
            message(7, sent_at=boundary),
            message(8, sent_at=boundary + timedelta(seconds=1)),
        ]
        client = FakeClient(rows, upper_id=8)
        gateway = GatewayUnderTest(client)
        result = await gateway.fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID,
            5, CUTOFF, not_before_at=boundary,
        )
        self.assertEqual([row.message_id for row in result.messages], [7, 8])
        self.assertEqual(result.through_message_id, 8)
        self.assertEqual(client.iter_calls[0][1]["min_id"], 5)

    async def test_old_rows_after_cursor_advance_without_reaching_prompt(self):
        boundary = CUTOFF - timedelta(hours=72)
        client = FakeClient([
            message(6, sent_at=boundary - timedelta(microseconds=1)),
        ], upper_id=6)
        gateway = GatewayUnderTest(client)
        result = await gateway.fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID,
            5, CUTOFF, not_before_at=boundary,
        )
        self.assertEqual(result.messages, [])
        self.assertEqual(result.through_message_id, 6)

    async def test_sparse_ids_and_empty_rows_advance_cursor_without_budget_exhaustion(self):
        """261: ID-диапазон не является числом содержательных сообщений.

        Telegram IDs могут иметь большие дыры и пустые/service rows. Такой
        проход двигает курсор, но не помечается как ограниченный prompt-ом;
        возможный старый boundary skip остаётся отдельным фактом, который
        без чтения истории по одним ID установить нельзя.
        """
        boundary = CUTOFF - timedelta(hours=72)
        client = FakeClient([
            message(6, text="", sent_at=boundary),
            message(100, text="содержательное", sent_at=boundary),
        ], upper_id=100)
        result = await GatewayUnderTest(client).fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID,
            5, CUTOFF, not_before_at=boundary,
        )
        self.assertEqual([row.message_id for row in result.messages], [100])
        self.assertEqual(result.through_message_id, 100)
        self.assertFalse(result.budget_exhausted)

    async def test_budget_exhaustion_is_reported_without_advancing_past_omitted_text(self):
        first_text = "первое " * 40
        client = FakeClient([
            message(6, text=first_text),
            message(7, text="второе " * 40),
        ], upper_id=7)
        budget = prompt_size([
            SelectedMessage(6, 7, CUTOFF, first_text.strip()),
        ])
        result = await GatewayUnderTest(client).fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID,
            5, CUTOFF, max_prompt_bytes=budget,
        )
        self.assertEqual([row.message_id for row in result.messages], [6])
        self.assertEqual(result.through_message_id, 6)
        self.assertTrue(result.budget_exhausted)

    async def test_refill_never_truncates_first_new_row_after_a_prefix(self):
        """261: prefix уже занимает prompt, значит новый ряд не первый."""
        prefix_text = "уже выбрано " * 4000
        next_text = "новая строка не должна быть обрезана " * 500
        prefix = SelectedMessage(6, 7, CUTOFF, prefix_text.strip())
        client = FakeClient([message(7, text=next_text)], upper_id=7)
        result = await GatewayUnderTest(client).fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID,
            6, CUTOFF, max_prompt_bytes=prompt_size([prefix]),
            prefix_messages=[prefix],
        )
        self.assertEqual(result.messages, [])
        self.assertEqual(result.through_message_id, 6)
        self.assertTrue(result.budget_exhausted)

    async def test_fair_pass_defers_first_row_until_refill_can_fit_it(self):
        text = "x" * 50_000
        client = FakeClient([message(6, text=text)], upper_id=6)
        gateway = GatewayUnderTest(client)
        fair_budget = prompt_size([]) + 2_000

        deferred = await gateway.fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID,
            5, CUTOFF, max_prompt_bytes=fair_budget,
            defer_oversized_first=True,
        )
        self.assertEqual(deferred.messages, [])
        self.assertEqual(deferred.through_message_id, 5)
        self.assertTrue(deferred.budget_exhausted)

        refill = await gateway.fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID,
            deferred.through_message_id, CUTOFF,
        )
        self.assertEqual([row.message_id for row in refill.messages], [6])
        self.assertEqual(refill.messages[0].text, text)
        self.assertEqual(refill.through_message_id, 6)

    async def test_refill_truncates_row_that_exceeds_the_whole_prompt(self):
        text = "я" * (MAX_PROMPT_BYTES * 2)
        client = FakeClient([message(6, text=text)], upper_id=6)
        gateway = GatewayUnderTest(client)

        deferred = await gateway.fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID,
            5, CUTOFF, max_prompt_bytes=prompt_size([]) + 2_000,
            defer_oversized_first=True,
        )
        refill = await gateway.fetch(
            "session", PeerSpec("channel", 100123, 998877), CHAT_ID,
            deferred.through_message_id, CUTOFF,
        )
        self.assertEqual(refill.through_message_id, 6)
        self.assertTrue(refill.messages[0].text.endswith("[обрезано]"))
        self.assertLessEqual(prompt_size(refill.messages), MAX_PROMPT_BYTES)


if __name__ == "__main__":
    unittest.main()


class FakeForumTopic(ForumTopic):
    def __init__(self, topic_id, unread_count, *, top=4242, read=0):
        self.id = topic_id
        self.unread_count = unread_count
        self.top_message = top
        self.read_inbox_max_id = read
        self.date = CUTOFF - timedelta(days=1)
        self.short = False


class ForumClient(FakeClient):
    def __init__(self, topics, *, list_error=None, read_error_on=None):
        super().__init__([], upper_id=None)
        self.topics = topics
        self.list_error = list_error
        self.read_error_on = read_error_on
        self.topic_reads = []
        self.pages = []
        self.checks = []
        self.page_size = 100
        self.by_creation = False
        self.stuck = set()
        self.refused = set()
        self.missing = set()

    async def __call__(self, request):
        name = type(request).__name__
        if name == "GetForumTopicsRequest":
            self.pages.append((request.offset_topic, request.offset_id, request.offset_date))
            if self.list_error is not None:
                raise self.list_error
            start = next((i + 1 for i, t in enumerate(self.topics)
                          if t.id == request.offset_topic), 0)
            rows = self.topics[start:start + min(request.limit, self.page_size)]
            return SimpleNamespace(
                count=len(self.topics), topics=rows, order_by_create_date=self.by_creation,
                messages=[SimpleNamespace(id=t.top_message, date=CUTOFF)
                          for t in rows if isinstance(t, ForumTopic)])
        if name == "GetForumTopicsByIDRequest":
            self.checks.append(request.topics)
            return SimpleNamespace(topics=[t for t in self.topics
                                           if t.id in request.topics and t.id not in self.missing])
        if name == "ReadDiscussionRequest":
            if request.msg_id == self.read_error_on:
                raise RuntimeError("topic read failed")
            self.topic_reads.append((request.peer, request.msg_id, request.read_max_id))
            if request.msg_id in self.refused:
                return False
            if request.msg_id not in self.stuck:
                topic = next(t for t in self.topics if t.id == request.msg_id)
                topic.read_inbox_max_id = request.read_max_id
                if request.read_max_id >= topic.top_message:
                    topic.unread_count = 0
            return True
        return await super().__call__(request)


class TestBugForumTopicsStayUnread20260820(unittest.IsolatedAsyncioTestCase):
    """Форумные топики не помечались прочитанными.

    `send_read_acknowledge` уходит в `channels.readHistory`, у которого нет
    поля топика: общий счётчик группы гаснет, а бейджи топиков горят днями —
    ровно это Иван и увидел 20.08. Официальные клиенты закрывают топик
    отдельным `messages.readDiscussion`, по одному на каждый.
    """

    PEER = PeerSpec("channel", 100123, 998877)

    async def test_unread_topics_are_acknowledged_one_by_one(self):
        client = ForumClient([
            FakeForumTopic(1, unread_count=5),      # General
            FakeForumTopic(77, unread_count=1),
            FakeForumTopic(88, unread_count=0),     # читать нечего
            ForumTopicDeleted(99),                   # ForumTopicDeleted
        ])
        gateway = GatewayUnderTest(client)

        succeeded, failed, incomplete = await gateway.acknowledge_reads(
            "session", [(CHAT_ID, self.PEER, 4242)])

        self.assertEqual((succeeded, failed, incomplete), ([CHAT_ID], [], []))
        # Пометка peer осталась на месте, топики добавились сверх неё.
        self.assertEqual(len(client.read_ack_calls), 1)
        self.assertEqual(client.topic_reads, [
            ("exact-input-peer", 1, 4242),
            ("exact-input-peer", 77, 4242),
        ])

    async def test_ordinary_supergroup_is_not_broken_by_the_forum_probe(self):
        """Не форум отвечает CHANNEL_FORUM_MISSING — это штатный ответ."""
        client = ForumClient([], list_error=ChannelForumMissingError(request=None))
        gateway = GatewayUnderTest(client)

        succeeded, failed, incomplete = await gateway.acknowledge_reads(
            "session", [(CHAT_ID, self.PEER, 100)])

        self.assertEqual((succeeded, failed, incomplete), ([CHAT_ID], [], []))
        self.assertEqual(client.topic_reads, [])
        self.assertEqual(len(client.read_ack_calls), 1)

    async def test_failing_topic_does_not_undo_the_peer_acknowledgement(self):
        """Иначе один недоступный топик заставлял бы перечитывать всю группу
        заново на каждом тике: чат никогда не считался бы подтверждённым."""
        client = ForumClient([
            FakeForumTopic(1, unread_count=2),
            FakeForumTopic(55, unread_count=2),
        ], read_error_on=1)
        gateway = GatewayUnderTest(client)

        succeeded, failed, incomplete = await gateway.acknowledge_reads(
            "session", [(CHAT_ID, self.PEER, 7)])

        self.assertEqual((succeeded, failed, incomplete), ([CHAT_ID], [], [CHAT_ID]))
        self.assertEqual(len(client.read_ack_calls), 1)

    async def test_one_failing_topic_does_not_skip_the_rest(self):
        """Раньше исключение на N-м топике отменяло все последующие: закрытый
        или удалённый топик оставлял бы остальные непрочитанными навсегда."""
        client = ForumClient([
            FakeForumTopic(1, unread_count=2),
            FakeForumTopic(55, unread_count=2),
            FakeForumTopic(77, unread_count=2),
        ], read_error_on=55)
        gateway = GatewayUnderTest(client)

        await gateway.acknowledge_reads("session", [(CHAT_ID, self.PEER, 90)])

        self.assertEqual([row[1] for row in client.topic_reads], [1, 77])

    async def test_peer_unit_keeps_a_single_budget(self):
        """Два независимых таймаута удваивали бюджет чата, и шестнадцать
        чатов переставали укладываться в агрегатный лимит вызывающего."""
        client = ForumClient([FakeForumTopic(1, unread_count=1)])
        gateway = GatewayUnderTest(client)
        ticks = iter([1000.0, 1000.0 + gateway_module.PEER_OPERATION_TIMEOUT_S])
        gateway.monotonic = lambda: next(ticks)

        succeeded, failed, incomplete = await gateway.acknowledge_reads(
            "session", [(CHAT_ID, self.PEER, 9)])

        # Бюджет исчерпан пометкой peer — топики в этот тик не трогаем, но
        # сам чат подтверждён, и остаток закроется следующим тиком.
        self.assertEqual((succeeded, failed, incomplete), ([CHAT_ID], [], [CHAT_ID]))
        self.assertEqual(client.topic_reads, [])

    async def test_short_pages_use_the_correct_date_and_verify_each_topic(self):
        for creation in (True, False):
            with self.subTest(creation=creation):
                client = ForumClient([FakeForumTopic(n, 1, top=100 + n) for n in (1, 7)])
                client.page_size = 1
                client.by_creation = creation
                result = await GatewayUnderTest(client).acknowledge_reads(
                    "session", [(CHAT_ID, self.PEER, 110)])
                self.assertEqual(result, ([CHAT_ID], [], []))
                self.assertEqual(client.pages, [(0, 0, None), (
                    1, 101, client.topics[0].date if creation else CUTOFF)])
                self.assertEqual([r[1] for r in client.topic_reads], [1, 7])
                self.assertEqual(client.checks, [[1], [7]])

    async def test_large_forum_includes_the_last_page(self):
        client = ForumClient([FakeForumTopic(i, 1) for i in range(1, 150)])
        result = await GatewayUnderTest(client).acknowledge_reads(
            "session", [(CHAT_ID, self.PEER, 5000)])
        self.assertEqual(result, ([CHAT_ID], [], []))
        self.assertEqual([r[1] for r in client.topic_reads], list(range(1, 150)))
        self.assertEqual([len(batch) for batch in client.checks], [100, 49])

    async def test_partial_on_stale_refused_missing_and_list_failure(self):
        for mode in ("stuck", "refused", "missing", "timeout", "wrong_error"):
            with self.subTest(mode=mode):
                client = ForumClient([FakeForumTopic(1, 1), FakeForumTopic(7, 1)])
                if mode == "timeout":
                    client.list_error = TimeoutError()
                elif mode == "wrong_error":
                    client.list_error = RuntimeError("CHANNEL_FORUM_MISSING")
                else:
                    getattr(client, mode).add(1)
                result = await GatewayUnderTest(client).acknowledge_reads(
                    "session", [(CHAT_ID, self.PEER, 40)])
                self.assertEqual(result, ([CHAT_ID], [], [CHAT_ID]))
                self.assertEqual(len(client.read_ack_calls), 1)
                if mode == "stuck":
                    self.assertEqual([r[1] for r in client.topic_reads], [1, 7, 1])
                    self.assertEqual(client.checks, [[1, 7], [1]])

    async def test_no_read_beyond_manual_limit_or_of_already_covered_topics(self):
        client = ForumClient([FakeForumTopic(1, 1, read=38),
                              FakeForumTopic(6, 2, read=40), FakeForumTopic(43, 3)])
        result = await GatewayUnderTest(client).acknowledge_reads(
            "session", [(CHAT_ID, self.PEER, 40)], topics_only={CHAT_ID})
        self.assertEqual(result, ([CHAT_ID], [], []))
        self.assertEqual(client.read_ack_calls, [])
        self.assertEqual(client.topic_reads, [("exact-input-peer", 1, 40)])
        self.assertEqual(client.checks, [[1]])

    async def test_false_peer_ack_does_not_touch_topics(self):
        client = ForumClient([FakeForumTopic(1, 1)])
        client.send_read_acknowledge = AsyncMock(return_value=False)
        result = await GatewayUnderTest(client).acknowledge_reads(
            "session", [(CHAT_ID, self.PEER, 40)])
        self.assertEqual(result, ([], [CHAT_ID], []))
        self.assertEqual(client.pages, [])

    async def test_repeated_page_cannot_report_success_or_loop(self):
        class Repeated(ForumClient):
            async def __call__(self, request):
                if hasattr(request, "offset_topic"):
                    request.offset_topic = 0
                return await super().__call__(request)

        client = Repeated([FakeForumTopic(1, 0), FakeForumTopic(7, 1)])
        client.page_size = 1
        result = await GatewayUnderTest(client).acknowledge_reads(
            "session", [(CHAT_ID, self.PEER, 50)])
        self.assertEqual(result, ([CHAT_ID], [], [CHAT_ID]))
        self.assertEqual(len(client.pages), 2)

    async def test_legacy_group_never_asks_about_topics(self):
        """У basic group топиков не бывает — лишний запрос был бы и мусором,
        и расширением набора вызовов к Telegram без причины."""
        client = ForumClient([FakeForumTopic(1, unread_count=3)])
        gateway = GatewayUnderTest(client)

        await gateway.acknowledge_reads(
            "session", [(-321, PeerSpec("chat", 321, None), 5)])

        self.assertEqual(client.pages, [])
        self.assertEqual(client.topic_reads, [])


class _PerPeerClient(FakeClient):
    """Отвечает на GetPeerDialogs по одному peer и умеет сломать или
    повесить выбранные."""

    def __init__(self, tops, *, broken=(), hung=()):
        super().__init__([], upper_id=None)
        self.tops = tops
        self.broken = set(broken)
        self.hung = set(hung)
        self.active = 0
        self.max_active = 0
        self.hung_started = asyncio.Event()
        self.hung_started_count = 0
        self.healthy_tail_done = asyncio.Event()
        self.healthy_tail_count = 0

    async def __call__(self, request):
        self.raw_calls.append(request)
        requested = request.peers[0].peer
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        try:
            if requested in self.broken:
                raise RuntimeError("stale access hash")
            if requested in self.hung:
                self.hung_started_count += 1
                if self.hung_started_count == gateway_module.PEER_OPERATION_CONCURRENCY:
                    self.hung_started.set()
                await asyncio.Event().wait()
            self.healthy_tail_count += 1
            if self.healthy_tail_count == 4:
                self.healthy_tail_done.set()
            return SimpleNamespace(dialogs=[
                SimpleNamespace(peer=requested, top_message=self.tops[requested]),
            ])
        finally:
            self.active -= 1


class _PerPeerGateway(GatewayUnderTest):
    def _input_peer(self, peer):
        return peer.telegram_chat_id()


class TestBugMorningPeerTops20260913(unittest.IsolatedAsyncioTestCase):
    """Утренняя пометка прочитанным берёт вершины чатов по одному.

    13.09.2026 Telegram трогается только в утреннем окне, и пометка идёт до
    последнего сообщения каждого чата. Вершина запрашивается тем же
    GetPeerDialogs без листинга диалогов и чтения истории, но с изоляцией
    отказов, которая раньше жила внутри скана упоминаний (инцидент
    2026-08-14): один сломанный peer не имеет права оставить
    непрочитанными остальные."""

    async def test_tops_come_from_exact_peer_requests_in_one_connection(self):
        client = _PerPeerClient({-2: 20, -1: 10})
        tops, failed = await _PerPeerGateway(client).snapshot_peer_tops(
            "session", [
                (-2, PeerSpec("chat", 2, None)),
                (-1, PeerSpec("chat", 1, None)),
            ])
        self.assertEqual((tops, failed), ({-2: 20, -1: 10}, []))
        self.assertEqual(
            sorted(request.peers[0].peer for request in client.raw_calls), [-2, -1])
        self.assertTrue(all(len(request.peers) == 1 for request in client.raw_calls))
        self.assertEqual(client.get_calls, [])
        self.assertEqual(client.iter_calls, [])
        self.assertEqual(client.read_ack_calls, [])
        self.assertEqual((client.connect_calls, client.disconnect_calls), (1, 1))

    async def test_broken_peer_does_not_block_the_others(self):
        client = _PerPeerClient({-2: 20, -1: 10}, broken=[-2])
        tops, failed = await _PerPeerGateway(client).snapshot_peer_tops(
            "session", [
                (-2, PeerSpec("chat", 2, None)),
                (-1, PeerSpec("chat", 1, None)),
            ])
        self.assertEqual((tops, failed), ({-1: 10}, [-2]))
        self.assertEqual(client.disconnect_calls, 1)

    async def test_many_hung_peers_cannot_starve_healthy_tail(self):
        selected = [
            (-index, PeerSpec("chat", index, None)) for index in range(16, 0, -1)
        ]
        client = _PerPeerClient(
            {-index: index for index in range(1, 17)},
            hung=[-index for index in range(5, 17)],
        )
        with patch(
                "sunny_digest.telegram_gateway.PEER_OPERATION_TIMEOUT_S", 0.02):
            operation = asyncio.create_task(
                _PerPeerGateway(client).snapshot_peer_tops("session", selected))
            try:
                await asyncio.wait_for(client.hung_started.wait(), timeout=1)
                self.assertEqual(client.max_active, 4)
                await asyncio.wait_for(client.healthy_tail_done.wait(), timeout=1)
                tops, failed = await asyncio.wait_for(operation, timeout=1)
            finally:
                if not operation.done():
                    operation.cancel()
                    await asyncio.gather(operation, return_exceptions=True)
        self.assertEqual(failed, list(range(-16, -4)))
        self.assertEqual(tops, {-4: 4, -3: 3, -2: 2, -1: 1})
        self.assertEqual(client.max_active, 4)
        self.assertEqual(client.disconnect_calls, 1)

    async def test_cancelled_batch_joins_siblings_before_disconnect(self):
        class CancellingClient(FakeClient):
            def __init__(self):
                super().__init__([], upper_id=None)
                self.started = asyncio.Event()
                self.started_count = 0
                self.cancelled = []

            async def __call__(self, request):
                requested = request.peers[0].peer
                self.started_count += 1
                if self.started_count == 2:
                    self.started.set()
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    self.cancelled.append(requested)
                    raise

        client = CancellingClient()
        task = asyncio.create_task(_PerPeerGateway(client).snapshot_peer_tops(
            "session", [
                (-2, PeerSpec("chat", 2, None)),
                (-1, PeerSpec("chat", 1, None)),
            ]))
        await asyncio.wait_for(client.started.wait(), timeout=0.1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task

        self.assertEqual(sorted(client.cancelled), [-2, -1])
        self.assertEqual(client.disconnect_calls, 1)

    async def test_cancelled_connect_still_disconnects_partial_client(self):
        class ConnectingClient(FakeClient):
            def __init__(self):
                super().__init__([], upper_id=None)
                self.connect_started = asyncio.Event()

            async def connect(self):
                self.connect_calls += 1
                self.connected = True
                self.connect_started.set()
                await asyncio.Event().wait()

        client = ConnectingClient()
        task = asyncio.create_task(GatewayUnderTest(client).snapshot_peer_tops(
            "session", [(CHAT_ID, PeerSpec("channel", 100123, 998877))]))
        await asyncio.wait_for(client.connect_started.wait(), timeout=0.1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task

        self.assertEqual(client.disconnect_calls, 1)
        self.assertFalse(client.connected)

    async def test_repeated_cancel_waits_for_disconnect_to_finish(self):
        class SlowDisconnectClient(_PerPeerClient):
            def __init__(self):
                super().__init__({CHAT_ID: 1})
                self.disconnect_started = asyncio.Event()
                self.allow_disconnect = asyncio.Event()

            def disconnect(self):
                self.disconnect_calls += 1
                self.disconnect_started.set()

                async def finish():
                    await self.allow_disconnect.wait()
                    self.connected = False

                return asyncio.shield(asyncio.create_task(finish()))

        client = SlowDisconnectClient()
        task = asyncio.create_task(_PerPeerGateway(client).snapshot_peer_tops(
            "session", [(CHAT_ID, PeerSpec("channel", 100123, 998877))]))
        await asyncio.wait_for(client.disconnect_started.wait(), timeout=0.1)
        task.cancel()
        await asyncio.sleep(0)
        task.cancel()
        await asyncio.sleep(0)
        self.assertFalse(task.done())
        client.allow_disconnect.set()
        with self.assertRaises(asyncio.CancelledError):
            await task

        self.assertEqual(client.disconnect_calls, 1)
        self.assertFalse(client.connected)

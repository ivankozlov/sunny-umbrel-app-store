from __future__ import annotations

import asyncio
import time
import base64
import binascii
import re
import unicodedata
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from .models import (
    DialogCandidate,
    FetchResult,
    PeerSpec,
    SelectedMessage,
)
from .prompting import prompt_size
from .version import (
    APP_VERSION,
    MAX_PROMPT_BYTES,
)


_MESSAGE_LINK_HOSTS = frozenset(("t.me", "telegram.me"))
_MESSAGE_LINK_QUERY_KEYS = frozenset(("single", "thread", "t", "task", "option"))
_RESERVED_MESSAGE_LINK_ROOTS = frozenset((
    "a", "addemoji", "addlist", "addstickers", "addstyle", "addtheme",
    "auction", "auth", "bg", "boost", "c", "call", "confirmphone", "contact",
    "giftcode", "invoice", "iv", "joinchat", "k", "login", "m", "msg",
    "newbot", "nft", "oauth", "proxy", "setlanguage", "share", "socks",
    "web", "z",
))
_USERNAME = re.compile(r"^[A-Za-z0-9_]{1,32}$")
_DECIMAL = re.compile(r"^[1-9][0-9]*$")
_MEDIA_TIMESTAMP = re.compile(
    r"(?:[0-9]+|[0-9]+:[0-9]{1,2}|"
    r"(?:(?:[0-9]+h)?(?:[0-9]{1,2}m)?(?:[0-9]{1,2}s)?))"
)
_BASE64URL = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
PEER_OPERATION_TIMEOUT_S = 30.0
PEER_OPERATION_CONCURRENCY = 4
# Страница и независимый предел обхода на случай зацикленного ответа.
MAX_FORUM_TOPICS = 100
MAX_FORUM_PAGES = 32
UNKNOWN_SENDER = "Неизвестный отправитель"


async def _gather_peer_tasks(tasks):
    """Cancel and join every peer task before its shared client disconnects."""
    try:
        return await asyncio.gather(*tasks)
    except BaseException:
        async def cancel_and_join() -> None:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

        cleanup = asyncio.create_task(cancel_and_join())
        while not cleanup.done():
            try:
                await asyncio.shield(cleanup)
            except asyncio.CancelledError:
                continue
        cleanup.result()
        raise


async def _disconnect_client(client) -> None:
    """Finish disconnect even if cancellation arrives during cleanup."""
    cleanup = asyncio.ensure_future(client.disconnect())
    cancelled = False
    while not cleanup.done():
        try:
            await asyncio.shield(cleanup)
        except asyncio.CancelledError:
            cancelled = True
    cleanup.result()
    if cancelled:
        raise asyncio.CancelledError()


def _positive_decimal(value: str, label: str, *, maximum: int = 2**63 - 1) -> int:
    if not _DECIMAL.fullmatch(value):
        raise ValueError(f"Telegram message link {label} is invalid")
    number = int(value)
    if number > maximum:
        raise ValueError(f"Telegram message link {label} is invalid")
    return number


def _message_link_query(query: str, *, path_has_thread: bool) -> Dict[str, str]:
    if "%" in query:
        raise ValueError("Telegram message link query is invalid")
    if not query:
        return {}
    fields = query.split("&")
    if (len(fields) > len(_MESSAGE_LINK_QUERY_KEYS)
            or any(not field for field in fields)):
        raise ValueError("Telegram message link query is invalid")
    values: Dict[str, str] = {}
    for field in fields:
        key, separator, value = field.partition("=")
        if not separator:
            value = ""
        if key in values:
            raise ValueError("Telegram message link query is ambiguous")
        values[key] = value
    if not set(values).issubset(_MESSAGE_LINK_QUERY_KEYS):
        # `comment` targets a message in another linked discussion group, so
        # treating the path peer as the selected chat would be unsafe.
        raise ValueError("Telegram message link query is unsupported")
    if "single" in values and values["single"]:
        raise ValueError("Telegram message link single flag is invalid")
    if "thread" in values:
        if path_has_thread:
            raise ValueError("Telegram message link thread is ambiguous")
        _positive_decimal(values["thread"], "thread id", maximum=2**31 - 1)
    if "t" in values and (
            not 1 <= len(values["t"]) <= 32
            or not _MEDIA_TIMESTAMP.fullmatch(values["t"])):
        raise ValueError("Telegram message link timestamp is invalid")
    if "task" in values:
        _positive_decimal(values["task"], "task id", maximum=2**31 - 1)
    if "option" in values:
        option = values["option"]
        if not 1 <= len(option) <= 1024 or not _BASE64URL.fullmatch(option):
            raise ValueError("Telegram message link option is invalid")
        try:
            base64.urlsafe_b64decode(option + "=" * (-len(option) % 4)).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            raise ValueError("Telegram message link option is invalid") from None
    return values


def parse_message_link(value: Any) -> Tuple[str, Any]:
    """Return an exact group locator without fetching or following the URL."""
    if (not isinstance(value, str) or not 1 <= len(value) <= 2048
            or value != value.strip()
            or any(ord(char) > 127 or ord(char) < 32 or ord(char) == 127
                   or unicodedata.category(char) in ("Cf", "Cs")
                   for char in value)):
        raise ValueError("Telegram message link is invalid")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        raise ValueError("Telegram message link is invalid") from None
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Telegram message link is invalid")

    if parsed.scheme == "https":
        if parsed.netloc.lower() not in _MESSAGE_LINK_HOSTS or port is not None:
            raise ValueError("Telegram message link host is invalid")
        if ("%" in parsed.path or "\\" in parsed.path
                or not parsed.path.startswith("/") or parsed.path.endswith("/")):
            raise ValueError("Telegram message link path is invalid")
        parts = parsed.path[1:].split("/")
        if any(not part for part in parts):
            raise ValueError("Telegram message link path is invalid")
        if parts[0] == "c":
            if len(parts) not in (3, 4):
                raise ValueError("Telegram private message link path is invalid")
            _message_link_query(parsed.query, path_has_thread=len(parts) == 4)
            channel_id = _positive_decimal(parts[1], "channel")
            for part in parts[2:]:
                _positive_decimal(part, "message id", maximum=2**31 - 1)
            if channel_id > 2**63 - 1 - 1_000_000_000_000:
                raise ValueError("Telegram message link channel is invalid")
            return "channel", channel_id
        if (len(parts) not in (2, 3)
                or parts[0].lower() in _RESERVED_MESSAGE_LINK_ROOTS
                or not _USERNAME.fullmatch(parts[0])):
            raise ValueError("Telegram public message link path is invalid")
        _message_link_query(parsed.query, path_has_thread=len(parts) == 3)
        for part in parts[1:]:
            _positive_decimal(part, "message id", maximum=2**31 - 1)
        return "username", parts[0].lower()
    raise ValueError("Telegram message link scheme is invalid")


def _truncate_first_to_budget(message: SelectedMessage,
                              max_prompt_bytes: int,
                              chat_title: Optional[str],
                              prefix_messages: Sequence[SelectedMessage] = ()) -> SelectedMessage:
    """Fit one anomalously large row into the caller's per-chat budget."""
    if prompt_size(list(prefix_messages) + [message], chat_title) <= max_prompt_bytes:
        return message
    # Сначала режется текст; если строка не влезает и пустой, уходят подписи
    # материалов (ревью 0.2.22): до 20 подписей по 80 символов способны
    # переполнить узкую долю чата, а при `material_count` такого не было.
    for labels in (message.material_labels, ()):
        fitted = _fit_text(message, labels, max_prompt_bytes, chat_title,
                           prefix_messages)
        if fitted is not None:
            return fitted
    raise ValueError("one Telegram message cannot fit the prompt budget")


def _fit_text(message: SelectedMessage, labels: Tuple[str, ...],
              max_prompt_bytes: int, chat_title: Optional[str],
              prefix_messages: Sequence[SelectedMessage]) -> Optional[SelectedMessage]:
    suffix = "\n[обрезано]"
    low, high = 0, len(message.text)
    best = ""
    while low <= high:
        middle = (low + high) // 2
        candidate_text = message.text[:middle].rstrip() + suffix
        candidate = SelectedMessage(
            message.message_id, message.sender_id, message.sent_at,
            candidate_text, message.sender_name, message.material_urls, labels)
        if (prompt_size(list(prefix_messages) + [candidate], chat_title)
                <= max_prompt_bytes):
            best = candidate_text
            low = middle + 1
        else:
            high = middle - 1
    if not best:
        return None
    return SelectedMessage(
        message.message_id, message.sender_id, message.sent_at, best,
        message.sender_name, message.material_urls, labels)


MATERIAL_LABEL_UTF16 = 80


def _message_material_urls(message: Any) -> Tuple[str, ...]:
    return _message_materials(message)["material_urls"]


def _message_materials(message: Any) -> Dict[str, Tuple[str, ...]]:
    """Прямые HTTP(S)-ссылки из уже полученного сообщения, без запросов.

    TNN удаляет сообщения через сутки (задача 235): ссылка на сообщение
    перестаёт открываться. URL берём из entities, включая скрытые под текстом;
    offset/length Telegram считает в UTF-16 ДО strip, а не в символах Python.
    """
    raw = str(message.message or "").encode("utf-16-le")
    urls: List[str] = []
    labels: List[str] = []
    for entity in getattr(message, "entities", None) or ():
        kind = type(entity).__name__
        if kind not in ("MessageEntityTextUrl", "MessageEntityUrl"):
            continue
        offset = getattr(entity, "offset", None)
        length = getattr(entity, "length", None)
        visible = None
        if (isinstance(offset, int) and isinstance(length, int)
                and offset >= 0 and length > 0
                and (offset + length) * 2 <= len(raw)):
            try:
                visible = raw[offset * 2:(offset + length) * 2].decode("utf-16-le")
            except UnicodeDecodeError:
                visible = None
        if kind == "MessageEntityTextUrl":
            url = entity.url
        else:
            if visible is None:
                continue
            url = visible
            # Telegram распознаёт и ссылки без схемы: example.org/article.
            if "://" not in url:
                url = "https://" + url
        if (not isinstance(url, str) or not url
                or any(char.isspace() or unicodedata.category(char) in
                       ("Cc", "Cf", "Cs") for char in url)):
            continue
        try:
            parsed = urlsplit(url)
            if (parsed.scheme not in ("http", "https") or not parsed.hostname
                    or parsed.username is not None or parsed.password is not None):
                continue
            parsed.port  # Невалидный порт — не рабочая ссылка на материал.
        except ValueError:
            continue
        if url not in urls:
            urls.append(url)
            # Подпись — только видимый текст сообщения: скрытый адрес
            # TextUrl в промпт не уходит (задача 235).
            label = _clean_text(visible or "", max_utf16_units=MATERIAL_LABEL_UTF16)
            labels.append(label or "ссылка")
    return {"material_urls": tuple(urls), "material_labels": tuple(labels)}


def _clean_text(value: Any, *, max_utf16_units: Optional[int] = None) -> str:
    raw = "" if value is None else str(value)
    clean = "".join(
        " " if char.isspace() else char
        for char in raw
        if (char.isspace()
            or unicodedata.category(char) not in ("Cc", "Cf", "Cs"))
    )
    clean = " ".join(clean.split())
    if max_utf16_units is None:
        return clean
    used = 0
    kept: List[str] = []
    for char in clean:
        units = 2 if ord(char) > 0xFFFF else 1
        if used + units > max_utf16_units:
            break
        kept.append(char)
        used += units
    return "".join(kept)


def _sender_display(message: Any) -> str:
    post_author = _clean_text(getattr(message, "post_author", None))
    if post_author:
        return _clean_text(post_author, max_utf16_units=160)
    sender = getattr(message, "sender", None)
    if sender is not None:
        full_name = " ".join(filter(None, (
            _clean_text(getattr(sender, "first_name", None)),
            _clean_text(getattr(sender, "last_name", None)),
        )))
        display = full_name or _clean_text(getattr(sender, "title", None))
        if not display:
            username = _clean_text(getattr(sender, "username", None))
            display = f"@{username}" if username else ""
        if display:
            return _clean_text(display, max_utf16_units=160)
    return UNKNOWN_SENDER


class TelethonGateway:
    """Telethon boundary. Imports stay local so unit tests need no network library."""

    def __init__(self, api_id: int, api_hash: str, proxy: Dict[str, Any]):
        expected_proxy = {
            "proxy_type": "socks5",
            "addr": "127.0.0.1",
            "port": 7891,
            "rdns": True,
        }
        if proxy != expected_proxy:
            raise ValueError("Telegram requires the app-scoped SOCKS proxy")
        # Часы peer-unit: подменяются в тестах, поэтому дедлайн проверяем
        # именно ими, а не time.monotonic напрямую.
        self.monotonic = time.monotonic
        self.api_id = api_id
        self.api_hash = api_hash
        self.proxy = dict(expected_proxy)

    def _modules(self):
        from telethon import TelegramClient as BaseClient, utils
        from telethon.errors import SessionPasswordNeededError
        from telethon.sessions import StringSession
        from telethon.tl.types import InputPeerChannel, InputPeerChat, InputPeerUser

        class TelegramClient(BaseClient):
            # Telethon 1.44 calls _on_login even from connect() on an
            # existing StringSession. receive_updates=False alone still
            # fetches updates.getDifference, including before owner checks.
            async def _on_login(self, user):
                self._mb_entity_cache.set_self_user(user.id, user.bot, user.access_hash)
                self._authorized = True
                return user

            async def _update_loop(self):
                # All reads are explicit RPCs. Never catch up or poll.
                return

        return (TelegramClient, utils, SessionPasswordNeededError, StringSession,
                InputPeerChannel, InputPeerChat, InputPeerUser)

    def _client(self, session_text: str):
        TelegramClient, _, _, StringSession, _, _, _ = self._modules()
        return TelegramClient(
            StringSession(session_text), self.api_id, self.api_hash,
            receive_updates=False,
            proxy=self.proxy,
            device_model="Sunny Umbrel",
            system_version="umbrelOS",
            app_version=APP_VERSION,
        )

    def _qr_client(self):
        """Fresh session that receives only the QR-login transport notification."""
        TelegramClient, _, _, StringSession, _, _, _ = self._modules()
        return TelegramClient(
            StringSession(""), self.api_id, self.api_hash,
            # `False` wraps every RPC in InvokeWithoutUpdatesRequest, which
            # prevents Telegram from sending UpdateLoginToken. `_update_loop`
            # stays overridden above, so this never becomes a general reader.
            receive_updates=True,
            proxy=self.proxy,
            device_model="Sunny Umbrel",
            system_version="umbrelOS",
            app_version=APP_VERSION,
        )

    def _peer_dialog_modules(self):
        from telethon.tl.functions.messages import GetPeerDialogsRequest
        from telethon.tl.types import InputDialogPeer
        return InputDialogPeer, GetPeerDialogsRequest

    async def probe_authorization(self, session_text: str) -> bool:
        """Verify the existing session without reading dialogs or messages."""
        client = self._client(session_text)
        try:
            await client.connect()
            return bool(await client.is_user_authorized())
        finally:
            await _disconnect_client(client)

    async def send_code(self, session_text: str, phone: str) -> Tuple[str, str]:
        client = self._client(session_text)
        try:
            await client.connect()
            sent = await client.send_code_request(phone)
            return client.session.save(), sent.phone_code_hash
        finally:
            await _disconnect_client(client)

    async def submit_code(self, session_text: str, phone: str, code: str,
                          phone_code_hash: str) -> Tuple[str, bool]:
        _, _, SessionPasswordNeededError, _, _, _, _ = self._modules()
        client = self._client(session_text)
        await client.connect()
        try:
            try:
                await client.sign_in(phone=phone, code=code, phone_code_hash=phone_code_hash)
            except SessionPasswordNeededError:
                return client.session.save(), True
            if not await client.is_user_authorized():
                raise RuntimeError("Telegram authorization did not complete")
            return client.session.save(), False
        finally:
            await client.disconnect()

    async def submit_password(self, session_text: str, password: str) -> str:
        client = self._client(session_text)
        await client.connect()
        try:
            await client.sign_in(password=password)
            if not await client.is_user_authorized():
                raise RuntimeError("Telegram authorization did not complete")
            return client.session.save()
        finally:
            await client.disconnect()

    async def authorize_qr(self, show, check_lease) -> Tuple[str, bool]:
        """Authorize one explicit QR attempt without starting Telethon's update loop."""
        from telethon import functions, types
        from telethon.errors import SessionPasswordNeededError

        # QR recovery must never attach its short-lived login update reader to
        # the revoked/old session. The candidate starts with a fresh auth key.
        client = self._qr_client()
        shown = False
        try:
            await client.connect()
            check_lease()
            request = functions.auth.ExportLoginTokenRequest(
                self.api_id, self.api_hash, [],
            )
            token = await client(request)
            if not isinstance(token, types.auth.LoginToken):
                raise ValueError("Telegram QR token was not issued")

            # `show` is synchronous: the guardian holds the current candidate
            # session and publishes the QR before Telegram can receive its scan.
            show(
                client.session.save(),
                "tg://login?token=" + base64.urlsafe_b64encode(token.token).decode("ascii").rstrip("="),
                token.expires,
            )
            shown = True

            while True:
                expires_in = (token.expires - datetime.now(timezone.utc)).total_seconds()
                if expires_in <= 0:
                    raise TimeoutError("Telegram QR code expired")
                check_lease()
                try:
                    update = await asyncio.wait_for(client._updates_queue.get(), expires_in)
                except asyncio.TimeoutError:
                    raise TimeoutError("Telegram QR code expired") from None
                check_lease()
                if not self._is_login_token_update(update, types):
                    continue

                # Stop showing or accepting cancellation of a scanned token
                # before the first redemption operation can yield.
                show(client.session.save(), None, None)
                # The notification only tells us to redeem this exact token.
                # A normal update loop would fetch differences here, which is
                # forbidden for the short authorization-only client.
                try:
                    check_lease()
                    result = await client(request)
                    if isinstance(result, types.auth.LoginTokenMigrateTo):
                        await client._switch_dc(result.dc_id)
                        show(client.session.save(), None, None)
                        check_lease()
                        result = await client(functions.auth.ImportLoginTokenRequest(result.token))
                    if not isinstance(result, types.auth.LoginTokenSuccess):
                        raise ValueError("Telegram QR authorization incomplete")
                    await client._on_login(result.authorization.user)
                except SessionPasswordNeededError:
                    return client.session.save(), True
                return client.session.save(), False
        finally:
            try:
                if shown:
                    # Clear the QR for every terminal path and hand the guardian the
                    # newest session, including a migrated or 2FA-pending candidate.
                    show(client.session.save(), None, None)
            finally:
                await _disconnect_client(client)

    @staticmethod
    def _is_login_token_update(update, types) -> bool:
        """Accept only the QR-login MTProto notification, never general updates."""
        login = types.UpdateLoginToken
        if isinstance(update, login):
            return True
        if isinstance(update, types.UpdateShort):
            return isinstance(update.update, login)
        if isinstance(update, (types.Updates, types.UpdatesCombined)):
            return any(isinstance(row, login) for row in update.updates)
        return False

    async def resolve_message_links(
            self, session_text: str, links: Sequence[str]) -> List[DialogCandidate]:
        """Match locators to exact accessible peers without fetching linked messages."""
        targets = [parse_message_link(link) for link in links]
        wanted_channels = {locator for kind, locator in targets if kind == "channel"}
        wanted_usernames = {locator for kind, locator in targets if kind == "username"}
        _, utils, _, _, InputPeerChannel, InputPeerChat, InputPeerUser = self._modules()
        client = self._client(session_text)
        await client.connect()
        by_channel: Dict[int, DialogCandidate] = {}
        by_username: Dict[str, DialogCandidate] = {}
        try:
            if not await client.is_user_authorized():
                raise RuntimeError("Telegram session is not authorized")
            async for dialog in client.iter_dialogs(limit=500):
                entity = dialog.entity
                if (not bool(getattr(dialog, "is_group", False))
                        or bool(getattr(entity, "left", False))
                        or bool(getattr(entity, "broadcast", False))
                        or int(dialog.id) >= 0):
                    continue
                input_peer = utils.get_input_peer(entity)
                if isinstance(input_peer, InputPeerChannel):
                    peer = PeerSpec(
                        "channel", int(input_peer.channel_id), int(input_peer.access_hash))
                elif isinstance(input_peer, InputPeerChat):
                    peer = PeerSpec("chat", int(input_peer.chat_id), None)
                elif isinstance(input_peer, InputPeerUser):
                    continue
                else:
                    continue
                title = _clean_text(
                    dialog.name or "Unnamed chat", max_utf16_units=160,
                ) or "Unnamed chat"
                candidate = DialogCandidate(int(dialog.id), title, peer)
                if peer.kind == "channel" and peer.peer_id in wanted_channels:
                    if peer.peer_id in by_channel:
                        raise RuntimeError("Telegram returned a duplicated group peer")
                    by_channel[peer.peer_id] = candidate
                usernames: List[str] = []
                primary = getattr(entity, "username", None)
                if isinstance(primary, str):
                    usernames.append(primary)
                for row in getattr(entity, "usernames", None) or ():
                    username = getattr(row, "username", None)
                    if getattr(row, "active", False) and isinstance(username, str):
                        usernames.append(username)
                for username in usernames:
                    canonical = username.lower()
                    if canonical not in wanted_usernames:
                        continue
                    previous = by_username.get(canonical)
                    if previous is not None and previous.chat_id != candidate.chat_id:
                        raise RuntimeError("Telegram returned an ambiguous group username")
                    by_username[canonical] = candidate
                if (wanted_channels.issubset(by_channel)
                        and wanted_usernames.issubset(by_username)):
                    break

            selected: List[DialogCandidate] = []
            seen = set()
            for kind, locator in targets:
                candidate = (
                    by_channel.get(locator)
                    if kind == "channel"
                    else by_username.get(locator)
                )
                if candidate is None:
                    raise ValueError(
                        "Telegram message link does not identify an accessible group")
                if candidate.chat_id in seen:
                    raise ValueError(
                        "message links identify the same Telegram group more than once")
                seen.add(candidate.chat_id)
                selected.append(candidate)
            return selected
        finally:
            await client.disconnect()

    async def authorize_relogin(self, session_text, phone, code_hash, check_lease, *, code=None, password=None):
        # Telethon 1.44 sign_in() also requests updates.getDifference after
        # login. Recovery only needs authentication, even on a wrong account.
        from telethon import functions, types, password as telegram_password
        from telethon.errors import SessionPasswordNeededError
        client = self._client(session_text)
        try:
            await client.connect()
            check_lease()
            if code is not None:
                try:
                    result = await client(functions.auth.SignInRequest(phone.lstrip("+"), code_hash, code))
                except SessionPasswordNeededError:
                    return client.session.save(), True
            else:
                challenge = await client(functions.account.GetPasswordRequest())
                proof = telegram_password.compute_check(challenge, password)
                check_lease()
                result = await client(functions.auth.CheckPasswordRequest(proof))
            if not isinstance(result, types.auth.Authorization):
                raise ValueError("Telegram authorization incomplete")
            return client.session.save(), False
        finally:
            await _disconnect_client(client)

    async def recover_peers(self, session_text, chat_ids, owner_matches, check_lease):
        """One explicitly authorized lookup for an unchanged, locked group set."""
        _, utils, _, _, InputPeerChannel, InputPeerChat, _ = self._modules()
        wanted = set(chat_ids)
        if not 1 <= len(wanted) <= 16 or len(wanted) != len(chat_ids):
            raise ValueError("invalid recovery scope")
        client = self._client(session_text)
        found = {}
        try:
            await client.connect()
            check_lease()
            me = await client.get_me()
            if me is None or me.bot or not owner_matches(me.id):
                raise PermissionError("Telegram owner mismatch")
            check_lease()
            async for dialog in client.iter_dialogs(limit=500):
                check_lease()
                if dialog.id not in wanted or not dialog.is_group:
                    continue
                entity = dialog.entity
                if any(getattr(entity, flag, False) for flag in ("left", "broadcast", "min", "deactivated")):
                    continue
                raw = utils.get_input_peer(entity)
                if isinstance(raw, InputPeerChannel):
                    peer = PeerSpec("channel", raw.channel_id, raw.access_hash)
                elif isinstance(raw, InputPeerChat):
                    peer = PeerSpec("chat", raw.chat_id, None)
                else:
                    continue
                if dialog.id != peer.telegram_chat_id() or dialog.id in found:
                    raise ValueError("inconsistent Telegram group identity")
                found[dialog.id] = peer
                if len(found) == len(wanted):
                    break
            return found
        finally:
            await _disconnect_client(client)

    async def logout_candidate(self, session_text: str) -> bool:
        # A failed is_user_authorized() is not confirmation of logout.
        client = self._client(session_text)
        try:
            await client.connect()
            return bool(await client.log_out())
        finally:
            await _disconnect_client(client)

    def _input_peer(self, peer: PeerSpec):
        _, _, _, _, InputPeerChannel, InputPeerChat, _ = self._modules()
        if peer.kind == "channel":
            return InputPeerChannel(peer.peer_id, int(peer.access_hash))
        if peer.kind == "chat":
            return InputPeerChat(peer.peer_id)
        raise ValueError("only an exact group peer can be read")

    def _validate_selected_peers(
            self, selected_peers: Sequence[Tuple[int, PeerSpec]]) -> Dict[int, PeerSpec]:
        if not selected_peers:
            raise ValueError("at least one exact peer is required")
        expected: Dict[int, PeerSpec] = {}
        for chat_id, peer in selected_peers:
            if type(chat_id) is not int or chat_id != peer.telegram_chat_id():
                raise ValueError("selected chat_id does not match peer")
            if chat_id in expected:
                raise ValueError("selected chat_id is duplicated")
            expected[chat_id] = peer
        return expected

    async def _snapshot_tops_connected(
            self, client: Any, selected_peers: Sequence[Tuple[int, PeerSpec]],
            utils: Any) -> Dict[int, int]:
        expected = self._validate_selected_peers(selected_peers)
        InputDialogPeer, GetPeerDialogsRequest = self._peer_dialog_modules()
        request = GetPeerDialogsRequest(peers=[
            InputDialogPeer(peer=self._input_peer(peer))
            for _, peer in selected_peers
        ])
        response = await client(request)
        tops: Dict[int, int] = {}
        for dialog in getattr(response, "dialogs", ()):
            chat_id = int(utils.get_peer_id(dialog.peer))
            if chat_id not in expected:
                raise RuntimeError("Telegram snapshot returned an unexpected peer")
            if chat_id in tops:
                raise RuntimeError("Telegram snapshot duplicated an exact peer")
            top = dialog.top_message
            if type(top) is not int or top < 0:
                raise RuntimeError("Telegram snapshot returned an invalid top message")
            tops[chat_id] = top
        if set(tops) != set(expected):
            raise RuntimeError("Telegram snapshot did not return the exact selected peer set")
        return tops

    async def snapshot_tops(
            self, session_text: str,
            selected_peers: Sequence[Tuple[int, PeerSpec]]) -> Dict[int, int]:
        """Return top IDs for the exact locked peers without listing dialogs/history."""
        self._validate_selected_peers(selected_peers)
        _, utils, _, _, _, _, _ = self._modules()
        client = self._client(session_text)
        await client.connect()
        try:
            if not await client.is_user_authorized():
                raise RuntimeError("Telegram session is not authorized")
            return await self._snapshot_tops_connected(client, selected_peers, utils)
        finally:
            await client.disconnect()

    async def snapshot_peer_tops(
            self, session_text: str,
            selected_peers: Sequence[Tuple[int, PeerSpec]],
    ) -> Tuple[Dict[int, int], List[int]]:
        """Вершины точных peer для утренней пометки прочитанным.

        Тот же `GetPeerDialogs`, что и у `snapshot_tops`: без листинга
        диалогов и без чтения истории, из ответа берётся только
        `top_message`. Отличие — изоляция: каждый peer запрашивается отдельно
        в общем соединении, с тем же 30-секундным дедлайном и не больше
        четырёх одновременно. Один протухший access_hash или зависший RPC
        (инцидент 2026-08-14) не должен оставить непрочитанными все чаты
        сразу, а общий запрос на весь набор падает целиком."""
        self._validate_selected_peers(selected_peers)
        _, utils, _, _, _, _, _ = self._modules()
        client = self._client(session_text)
        try:
            await client.connect()
            if not await client.is_user_authorized():
                raise RuntimeError("Telegram session is not authorized")
            semaphore = asyncio.Semaphore(PEER_OPERATION_CONCURRENCY)

            async def snapshot_one(
                    chat_id: int, peer: PeerSpec) -> Tuple[int, Optional[int]]:
                async with semaphore:
                    try:
                        tops = await asyncio.wait_for(
                            self._snapshot_tops_connected(
                                client, [(chat_id, peer)], utils),
                            timeout=PEER_OPERATION_TIMEOUT_S,
                        )
                        return chat_id, tops[chat_id]
                    except Exception:
                        # Отказ peer намеренно обезличен: текст ошибки
                        # Telegram наружу не идёт.
                        return chat_id, None

            tasks = [
                asyncio.create_task(snapshot_one(chat_id, peer))
                for chat_id, peer in selected_peers
            ]
            tops: Dict[int, int] = {}
            failed: List[int] = []
            for chat_id, top in await _gather_peer_tasks(tasks):
                if top is None:
                    failed.append(chat_id)
                else:
                    tops[chat_id] = top
            return tops, failed
        finally:
            await _disconnect_client(client)

    async def acknowledge_read(self, session_text: str, peer: PeerSpec,
                               through_message_id: int) -> None:
        succeeded, failed, incomplete = await self.acknowledge_reads(
            session_text, [(peer.telegram_chat_id(), peer, through_message_id)])
        if failed or incomplete or succeeded != [peer.telegram_chat_id()]:
            raise RuntimeError("Telegram read acknowledgement failed")

    @staticmethod
    def _topic_covered(topic, through: int) -> bool:
        # После ручного выпуска у темы ещё могут быть непрочитанные сообщения
        # ЗА разрешённой границей. Такой счётчик гасить нельзя.
        from telethon.tl.types import ForumTopic, ForumTopicDeleted
        if isinstance(topic, ForumTopicDeleted) or topic.id > through:
            return True
        if not isinstance(topic, ForumTopic) or topic.short:
            raise ValueError("incomplete forum topic")
        return (topic.unread_count == 0 or (
            topic.top_message > through and topic.read_inbox_max_id >= through))

    async def _read_topic_batch(self, client, input_peer, ids: List[int],
                                through: int) -> bool:
        from telethon.tl.functions.messages import (
            GetForumTopicsByIDRequest, ReadDiscussionRequest,
        )
        # Ответ RPC (даже True) не заменяет проверку. После таймаута Telegram
        # мог применить запрос. Повторяем один раз только оставшиеся темы.
        for _ in range(2):
            for topic_id in ids:
                try:
                    await client(ReadDiscussionRequest(
                        peer=input_peer, msg_id=topic_id, read_max_id=through))
                except Exception:
                    # Отказ одной темы не должен помешать остальным.
                    continue
            try:
                result = await client(GetForumTopicsByIDRequest(
                    peer=input_peer, topics=ids))
                rows = {row.id: row for row in result.topics}
                if len(rows) != len(result.topics) or set(rows) != set(ids):
                    return False
                ids = [i for i in ids if not self._topic_covered(rows[i], through)]
            except Exception:
                return False
            if not ids:
                return True
        return False

    async def _acknowledge_forum_topics(
            self, client, peer: PeerSpec, through_message_id: int) -> bool:
        """Обойти страницы и подтвердить темы в пределах одного дедлайна."""
        # В layer 227 запросы перенесены из channels в messages.
        from telethon.errors import ChannelForumMissingError
        from telethon.tl.functions.messages import GetForumTopicsRequest
        from telethon.tl.types import ForumTopic

        input_peer = self._input_peer(peer)
        offset_date, offset_id, offset_topic = None, 0, 0
        seen: set[int] = set()
        complete = True
        total = 0
        for _ in range(MAX_FORUM_PAGES):
            try:
                page = await client(GetForumTopicsRequest(
                    peer=input_peer, offset_date=offset_date, offset_id=offset_id,
                    offset_topic=offset_topic, limit=MAX_FORUM_TOPICS))
            except ChannelForumMissingError:
                return not seen  # Обычная супергруппа на первом запросе.
            if (type(page.count) is not int or page.count < 0
                    or len(page.topics) > MAX_FORUM_TOPICS):
                return False
            total = max(total, page.count)
            before = len(seen)
            unread = []
            for row in page.topics:
                if type(row.id) is not int or row.id <= 0:
                    return False
                if row.id in seen:
                    continue
                seen.add(row.id)
                if not self._topic_covered(row, through_message_id):
                    unread.append(row.id)
            if unread and not await self._read_topic_batch(
                    client, input_peer, unread, through_message_id):
                complete = False
            # Telegram вправе отдать меньше limit на любой странице.
            if len(seen) >= total:
                return complete
            if len(seen) == before:
                return False
            last = page.topics[-1]
            if not isinstance(last, ForumTopic) or last.top_message <= 0:
                return False
            offset_topic, offset_id = last.id, last.top_message
            # Из вложенных сообщений нужны только номер и дата для пагинации.
            offset_date = last.date if page.order_by_create_date else next(
                (m.date for m in page.messages if m.id == offset_id), None)
            if offset_date is None:
                return False
        return False

    async def acknowledge_reads(
            self, session_text: str,
            acknowledgements: Sequence[Tuple[int, PeerSpec, int]],
            *, topics_only: set[int] | frozenset[int] = frozenset(),
    ) -> Tuple[List[int], List[int], List[int]]:
        """Подтверждённые группы, отказы групп и неподтверждённые темы первых."""
        if not acknowledgements:
            return [], [], []
        for chat_id, peer, through_message_id in acknowledgements:
            if chat_id != peer.telegram_chat_id():
                raise ValueError("read acknowledgement chat_id does not match peer")
            if type(through_message_id) is not int or through_message_id < 0:
                raise ValueError("Telegram read acknowledgement ID is invalid")
        client = self._client(session_text)
        succeeded: List[int] = []
        failed: List[int] = []
        incomplete: List[int] = []
        try:
            await client.connect()
            if not await client.is_user_authorized():
                raise RuntimeError("Telegram session is not authorized")
            semaphore = asyncio.Semaphore(PEER_OPERATION_CONCURRENCY)

            async def acknowledge_one(
                    chat_id: int, peer: PeerSpec, through_message_id: int,
            ) -> Tuple[int, bool, bool]:
                async with semaphore:
                    # Один дедлайн на группу, все страницы и проверку результата.
                    deadline = self.monotonic() + PEER_OPERATION_TIMEOUT_S
                    if chat_id not in topics_only:
                        try:
                            # Упоминания больше не доставляются в Sunny. Оставить
                            # «@» до открытия чата владельцем, включая baseline.
                            accepted = await asyncio.wait_for(
                                client.send_read_acknowledge(
                                    self._input_peer(peer), max_id=through_message_id,
                                    clear_mentions=False,
                                ),
                                timeout=PEER_OPERATION_TIMEOUT_S,
                            )
                            if not accepted:
                                return chat_id, False, False
                        except Exception:
                            return chat_id, False, False
                    if peer.kind != "channel":
                        return chat_id, True, True
                    remaining = deadline - self.monotonic()
                    try:
                        verified = remaining > 0 and await asyncio.wait_for(
                            self._acknowledge_forum_topics(
                                client, peer, through_message_id),
                            timeout=remaining,
                        )
                    except Exception:
                        verified = False
                    return chat_id, True, verified

            tasks = [
                asyncio.create_task(acknowledge_one(chat_id, peer, through_message_id))
                for chat_id, peer, through_message_id in acknowledgements
            ]
            for chat_id, peer_ok, topics_ok in await _gather_peer_tasks(tasks):
                (succeeded if peer_ok else failed).append(chat_id)
                if peer_ok and not topics_ok:
                    incomplete.append(chat_id)
            return succeeded, failed, incomplete
        finally:
            await _disconnect_client(client)

    async def boundary_cursor(self, session_text: str, peer: PeerSpec,
                              not_before: datetime) -> int:
        """Последнее сообщение чата СТРОГО до нижней границы выпуска.

        Граница приходит снаружи и считается от времени приёмника: сам
        по себе этот вызов ничего не знает ни про ретроспективу, ни про
        то, первый это выпуск или сотый.
        """
        _, utils, _, _, _, _, _ = self._modules()
        client = self._client(session_text)
        await client.connect()
        try:
            boundary = not_before.astimezone(timezone.utc)
            messages = await client.get_messages(
                self._input_peer(peer), limit=1, offset_date=boundary)
            if not messages:
                return 0
            actual_chat_id = int(utils.get_peer_id(messages[0].peer_id))
            if actual_chat_id != peer.telegram_chat_id():
                raise RuntimeError("Telegram boundary cursor came from an unexpected peer")
            sent_at = messages[0].date
            if sent_at.tzinfo is None:
                sent_at = sent_at.replace(tzinfo=timezone.utc)
            if sent_at.astimezone(timezone.utc) >= boundary:
                raise RuntimeError("Telegram boundary cursor is not before the lookback boundary")
            return max(0, int(messages[0].id))
        finally:
            await client.disconnect()

    async def fetch(self, session_text: str, peer: PeerSpec, expected_chat_id: int,
                    from_message_id_exclusive: int, cutoff_at: datetime,
                    not_before_at: Optional[datetime] = None,
                    max_prompt_bytes: int = MAX_PROMPT_BYTES,
                    chat_title: Optional[str] = None,
                    prefix_messages: Sequence[SelectedMessage] = (),
                    defer_oversized_first: bool = False) -> FetchResult:
        if not_before_at is not None and not_before_at.tzinfo is None:
            raise ValueError("Telegram lower time boundary must be timezone-aware")
        if (type(max_prompt_bytes) is not int
                or not 0 < max_prompt_bytes <= MAX_PROMPT_BYTES):
            raise ValueError("Telegram prompt budget is invalid")
        if type(defer_oversized_first) is not bool:
            raise ValueError("Telegram first-row deferral is invalid")
        _, utils, _, _, _, _, _ = self._modules()
        client = self._client(session_text)
        await client.connect()
        through = from_message_id_exclusive
        # Второй fair-проход получает уже выбранные тем же чатом строки
        # только в памяти процесса. Иначе budget считал бы новую порцию как
        # независимый prompt и общий предел можно было бы превысить.
        prefix = list(prefix_messages)
        selected: List[SelectedMessage] = []
        not_before = (
            not_before_at.astimezone(timezone.utc)
            if not_before_at is not None else None
        )
        try:
            if not await client.is_user_authorized():
                raise RuntimeError("Telegram session is not authorized")
            # Telethon reverses offset semantics together with reverse=True,
            # and min_id can make offset_date ineffective. Resolve the remote
            # cutoff to an explicit exclusive max_id first, then scan only that
            # closed ID window. This also makes cursor=0 unambiguous.
            upper_messages = await client.get_messages(
                self._input_peer(peer), limit=1, offset_date=cutoff_at)
            if not upper_messages:
                return FetchResult(through, selected)
            upper_chat_id = int(utils.get_peer_id(upper_messages[0].peer_id))
            if upper_chat_id != expected_chat_id:
                raise RuntimeError("Telegram cutoff snapshot came from an unexpected peer")
            upper_id = int(upper_messages[0].id)
            if upper_id <= from_message_id_exclusive:
                return FetchResult(through, selected)
            # The frozen ID window and caller deadline bound the scan.
            # Empty events do not consume the prompt budget or end pagination.
            async for message in client.iter_messages(
                    self._input_peer(peer), min_id=from_message_id_exclusive,
                    max_id=upper_id + 1, reverse=True, limit=None):
                message_id = int(message.id)
                if message_id <= from_message_id_exclusive:
                    continue
                if message_id > upper_id:
                    raise RuntimeError("Telegram returned a message beyond the cutoff snapshot")
                actual_chat_id = int(utils.get_peer_id(message.peer_id))
                if actual_chat_id != expected_chat_id:
                    raise RuntimeError("Telegram returned a message from an unexpected peer")
                sent_at = message.date
                if sent_at.tzinfo is None:
                    sent_at = sent_at.replace(tzinfo=timezone.utc)
                sent_at = sent_at.astimezone(timezone.utc)
                if not_before is not None and sent_at < not_before:
                    through = max(through, message_id)
                    continue
                text = str(message.message or "").strip()
                if not text:
                    # Cursor follows fully viewed media/service events. No media
                    # download method is ever called.
                    through = max(through, message_id)
                    continue
                sender_name = _sender_display(message)
                candidate = SelectedMessage(
                    message_id=message_id,
                    sender_id=int(message.sender_id) if message.sender_id is not None else None,
                    sent_at=sent_at,
                    text=text,
                    sender_name=(
                        sender_name if sender_name != UNKNOWN_SENDER else None
                    ),
                    **_message_materials(message),
                )
                if (prompt_size(prefix + selected + [candidate], chat_title)
                        > max_prompt_bytes):
                    if prefix or selected or defer_oversized_first:
                        # Do not advance across text omitted from the bounded
                        # prompt; a later due run resumes from this message —
                        # for as long as the tail stays younger than that run's
                        # lower boundary. A tail that outlives the window is
                        # skipped instead, and the issue says so out loud
                        # (`digest_skip_note`). Refill's `prefix` means this
                        # is not the first row of the complete prompt: cutting
                        # it would acknowledge text which the model never saw
                        # intact. Первый fair-проход также может отложить
                        # единственную большую строку: refill либо поместит
                        # её целиком в общий бюджет, либо честно обрежет как
                        # аномально большую строку.
                        return FetchResult(through, selected, budget_exhausted=True)
                    candidate = _truncate_first_to_budget(
                        candidate, max_prompt_bytes, chat_title, prefix)
                selected.append(candidate)
                through = max(through, message_id)
            return FetchResult(through, selected)
        finally:
            await client.disconnect()

    async def logout(self, session_text: str) -> bool:
        if not session_text:
            return True
        client = self._client(session_text)
        await client.connect()
        try:
            if await client.is_user_authorized():
                return bool(await client.log_out())
            return True
        finally:
            await client.disconnect()

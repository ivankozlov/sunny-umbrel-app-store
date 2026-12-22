from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional

from .contracts import (
    MOSCOW,
    build_digest_upload,
    build_monitor_upload,
    canonical_digest_bytes,
    canonical_monitor_bytes,
    content_hash,
    parse_utc,
    validate_digest_upload,
    validate_gate,
    validate_monitor_upload,
    supergroup_link_prefix,
)
from .models import DialogCandidate, DigestChat, PeerSpec
from .mihomo import (
    MIHOMO_SOCKS_HOST,
    MIHOMO_SOCKS_PORT,
    MihomoRuntime,
    render_mihomo_config,
)
from .layout import (
    CHAT_DISPLAY_SCHEMA, DEFAULT_CHAT_EMOJI, ChatMeta, DigestLayout,
    DIGEST_STYLE_SCHEMA, validate_chat_display, validate_chat_display_row,
)
from .claude_relay import SUBSCRIPTION_MODEL
from .openrouter import (
    FALLBACK_MODEL_LABEL, OpenRouterError, create_digest,
    failure_label, render_digest_batches,
)
from .prompting import (
    PROMPT_PREFIX_BYTES,
    append_continuation,
    digest_skip_note,
    fit_by_lines,
    prepend_digest_note,
    prompt_size,
    render_digest_prompt,
)
from .openrouter_tunnel import OpenRouterTunnel, generate_openrouter_key
from .settings import (
    MAX_CONSENT_DAYS,
    validate_locked_chats,
    CONSENT_SCOPE,
    CONSENT_SCOPES,
    consent_active,
    load_credentials,
    load_settings,
    migrate_opus_48_model,
    new_source_id,
    save_initial_config,
    subscription_consented,
    validate_consent_expiry,
    validate_configure,
)
from .ssh_transport import SSHTransport, generate_upload_key
from .storage import (
    Paths,
    atomic_write_bytes,
    atomic_write_json,
    canonical_json_bytes,
    read_json,
    safe_unlink,
    unlink_atomic_material,
)
from .telegram_gateway import TelethonGateway, parse_message_link
from .telegram_probe import probe_telegram_session
from .version import (
    DEFAULT_LOOKBACK_HOURS,
    MAX_DIGEST_CHARS,
    MAX_PROMPT_BYTES,
    MAX_SELECTED_CHATS,
    MAX_UPLOAD_BYTES,
)
from .vpn_subscription import (
    ORIGIN_KEY,
    resolve_public_node_servers,
    _valid_dns_hostname,
    fetch_vless_subscription,
    validate_subscription_url,
)


GatewayFactory = Callable[[int, str, Dict[str, Any]], Any]
DigestFunction = Callable[[List[DigestChat], str, str, asyncio.Event], Awaitable[str]]
TransportFactory = Callable[[Paths, Dict[str, Any]], Any]
KeygenFunction = Callable[[Paths, str], Awaitable[tuple[str, str]]]
VPNRuntimeFactory = Callable[[Path], Any]
SubscriptionFetcher = Callable[[Any], Awaitable[List[Dict[str, Any]]]]
TelegramProbeFunction = Callable[
    [int, str, str, asyncio.Event], Awaitable[bool]
]


DIGEST_ACKNOWLEDGED_SCHEMA = "sunny.personal-chats.digest-acknowledged.v2"
WATCH_STATE_SCHEMA = "sunny.personal-chats.watch-state.v2"
REVOCATION_WARNING_SCHEMA = "sunny.personal-chats.revocation-warning.v2"
SESSION_OUTSTANDING_SCHEMA = "sunny.personal-chats.session-outstanding.v2"
DIALOG_CANDIDATES_SCHEMA = "sunny.personal-chats.dialog-candidates.v2"
TELEGRAM_SETUP_TIMEOUT_S = 90
TELEGRAM_DIALOG_TIMEOUT_S = 120
TELEGRAM_FETCH_TIMEOUT_S = 180
KEYGEN_TIMEOUT_S = 30
# Предел одной порции на всю цепочку звеньев. С 0.3.7 (подписка Claude Max,
# 21.12.2026) их до трёх подряд: подписка, Opus через OpenRouter и при его
# отказе GLM (03.10.2026). Каждый job — до 235 с бюджета плюс до 10 с
# ожидания reap ACK в JobBroker: 3 × 245 = 735 с, остальное — запас. Раньше
# здесь стояли 450 с на два вызова, третий не уложился бы.
OPENROUTER_TIMEOUT_S = 760
# A bounded number of prompts also bounds the paid work for one attempt.
MAX_DAILY_DIGEST_BATCHES = 8
# Пометка в начале выпуска: Иван должен знать, что пересказ сделала не та
# модель, что обычно, и почему.
FALLBACK_DIGEST_NOTE = (
    f"[выпуск собран запасной моделью {FALLBACK_MODEL_LABEL}: "
    "основная модель отказалась пересказывать переписку]")
# Глубина журнала прогонов в интерфейсе. Двадцати записей со схлопыванием
# повторов хватает, чтобы увидеть ночное окно целиком; статус при этом
# остаётся в пределах 16 КБ, которыми ограничено его чтение.
RECENT_RUNS_LIMIT = 20
VPN_SUBSCRIPTION_TIMEOUT_S = 30
VPN_RESOLVE_TIMEOUT_S = 15
# Сколько подряд тиков Telegram должен быть недоступен целиком,
# прежде чем заподозрить протухший адрес. Один тик — это обычная
# сетевая рябь; три подряд при живом gate (он идёт к приёмнику
# мимо VPN) означают, что маршрут мёртв, а не Telegram.
VPN_STALL_TICKS_BEFORE_RERESOLVE = 3
# Между попытками авторезолва: DNS обновляется не мгновенно, а
# каждая попытка гасит и поднимает маршрут.
VPN_RERESOLVE_COOLDOWN_S = 1800
VPN_REPAIR_RUN_LOCK_TIMEOUT_S = 240
VPN_REPAIR_TEST_TIMEOUT_S = 300
VPN_REPAIR_MAX_CANDIDATES = 8
SETUP_CONSENT_LEASE_S = 3600
# Попыток утренней пометки прочитанным за день. Чат, чья вершина или
# пометка стабильно падает, иначе держал бы день открытым и тащил в
# Telegram каждый тик окна — до 22 раз, ровно тот «в сети», против
# которого суточный режим и делался. Три попытки покрывают разовую рябь.
MORNING_READ_ACK_MAX_ATTEMPTS = 3
# Потолок тиков пометки за день, включая те, где Telegram не ответил ни на
# что. Такие тики попытку не тратят (тик мёртвого маршрута «в сети» не
# держит, а ночная ротация иначе съедала бы лимит до перерезолва), но
# отсюда их не отличить от живого соединения, где отказал каждый peer
# (FLOOD_WAIT на весь аккаунт, CHANNEL_PRIVATE у всех чатов): тогда без
# потолка снова шли бы все 22 тика окна. Девять тиков — больше 45 минут,
# с запасом дольше перерезолва после ротации (около получаса).
MORNING_READ_ACK_MAX_TICKS = 9


class VPNMigrationRequiredError(RuntimeError):
    """An accepted pre-VPN configuration cannot make Telegram connections."""


class VPNRepairFailed(RuntimeError):
    """No candidate established an authorized Telegram session."""


class VPNRollbackError(RuntimeError):
    """The previous VPN node could not be restarted after a failed repair."""


class TelegramSessionUnauthorized(VPNRepairFailed):
    """The stored Telegram session is no longer authorized."""


class ReceiverChainError(RuntimeError):
    """Цепочка приёмника откатилась, прыгнула или разошлась с локальной.

    Отдельный класс нужен с 13.09.2026: утром выпуск и пометка прочитанным
    идут независимо, и обычный отказ выпуска не отменяет пометку. Разрыв
    цепочки — не обычный отказ: он роняет весь тик до любого следующего
    обращения к Telegram, как и раньше."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _masked_phone(phone: str) -> str:
    digits = "".join(ch for ch in phone if ch.isdigit())
    return f"+***{digits[-4:]}" if len(digits) >= 4 else "+***"


def _load_dialog_candidates(paths: Paths) -> tuple[str, List[DialogCandidate]]:
    value = read_json(paths.dialog_candidates, max_bytes=512 * 1024)
    if not isinstance(value, dict) or set(value) != {
            "schema", "selection_id", "dialogs"}:
        raise ValueError("dialog candidates are invalid")
    if value.get("schema") != DIALOG_CANDIDATES_SCHEMA:
        raise ValueError("dialog candidates are invalid")
    try:
        selection_id = str(uuid.UUID(value.get("selection_id")))
    except (ValueError, TypeError, AttributeError):
        raise ValueError("dialog candidates are invalid") from None
    if selection_id != value.get("selection_id"):
        raise ValueError("dialog candidates are invalid")
    rows = value.get("dialogs")
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_SELECTED_CHATS:
        raise ValueError("dialog candidates are invalid")
    candidates = [DialogCandidate.from_private_dict(row) for row in rows]
    if len({row.chat_id for row in candidates}) != len(candidates):
        raise ValueError("dialog candidates are invalid")
    return selection_id, candidates


def _extended_cursor_rows(rows, chat_id: int, fresh: Dict[str, Any],
                          order: List[int]) -> List[Dict[str, Any]]:
    """Вставить запись нового чата, сохранив порядок и не тронув остальные.

    Новый chat_id почти никогда не оказывается в конце: порядок — по
    возрастанию, а он отрицательный. Поэтому векторы пересобираются по
    заданному порядку, а не дописываются с хвоста."""
    existing = {row["chat_id"]: row for row in rows}
    existing[chat_id] = fresh
    return [existing[value] for value in order]


class _TelegramContact:
    """Gateway одного тика: было ли обращение к Telegram и ответил ли он.

    Ревью 13.09.2026. Пока шёл поминутный скан упоминаний, он стоял первым
    в каждом тике и своим успехом обнулял счётчик stall раньше выпуска.
    Утренний проход такого сброса не имеет, и правило «любой отказ после
    gate» копило stall от сбоев, к маршруту не относящихся: OpenRouter,
    туннель, keygen, выгрузка, цепочка приёмника. Три таких тика подряд
    запускали перерезолв VPN и гасили живой маршрут.

    Поэтому считается сам Telegram. Тик мёртвого маршрута — тот, где была
    хоть одна Telegram-операция и не ответила ни одна; агрегатный таймаут,
    провал всех чатов по своим таймаутам и исключение самой операции сюда
    попадают, как и раньше. Ответ хотя бы одной — вершина или пометка хотя
    бы одного чата, граница или выборка выпуска — доказывает, что маршрут
    жив. Набор методов закрыт намеренно: новая операция тика без учёта здесь
    упадёт на AttributeError, а не выпадет из детектора молча."""

    def __init__(self, gateway: Any):
        self._gateway = gateway
        self.attempted = False
        self.answered = False

    async def _observe(self, call: Awaitable[Any], per_chat: bool) -> Any:
        result = await call
        # Пачечные операции возвращают (успешные, отказавшие): штатный
        # возврат, где отказали все чаты, — ответом не считается.
        if not per_chat or (isinstance(result, tuple) and result and result[0]):
            self.answered = True
        return result

    def snapshot_tops(self, *args: Any, **kwargs: Any) -> Awaitable[Any]:
        self.attempted = True
        return self._observe(
            self._gateway.snapshot_tops(*args, **kwargs), per_chat=False)

    def snapshot_peer_tops(self, *args: Any, **kwargs: Any) -> Awaitable[Any]:
        self.attempted = True
        return self._observe(
            self._gateway.snapshot_peer_tops(*args, **kwargs), per_chat=True)

    def acknowledge_reads(self, *args: Any, **kwargs: Any) -> Awaitable[Any]:
        self.attempted = True
        return self._observe(
            self._gateway.acknowledge_reads(*args, **kwargs), per_chat=True)

    def boundary_cursor(self, *args: Any, **kwargs: Any) -> Awaitable[Any]:
        self.attempted = True
        return self._observe(
            self._gateway.boundary_cursor(*args, **kwargs), per_chat=False)

    def fetch(self, *args: Any, **kwargs: Any) -> Awaitable[Any]:
        self.attempted = True
        return self._observe(
            self._gateway.fetch(*args, **kwargs), per_chat=False)


def _gate_cursor(gate: Dict[str, Any], chat_id: int) -> Optional[int]:
    """Курсор чата в gate приёмника, либо None, если чата там нет.

    Имя намеренно не `remote_cursor`: так уже называется локальная переменная
    в `_run_monitor`, и совпадение сделало бы модульную функцию невидимой
    внутри всего метода."""
    for row in gate["monitor"]["cursors"]:
        if row["chat_id"] == chat_id:
            return row["through_message_id"]
    return None


class Collector:
    def __init__(
        self,
        paths: Paths,
        *,
        gateway_factory: GatewayFactory = TelethonGateway,
        digest_function: DigestFunction = create_digest,
        tunnel_factory: Any = OpenRouterTunnel,
        openrouter_keygen_function: Any = generate_openrouter_key,
        transport_factory: TransportFactory = SSHTransport,
        keygen_function: KeygenFunction = generate_upload_key,
        vpn_runtime_factory: VPNRuntimeFactory = MihomoRuntime,
        subscription_fetcher: SubscriptionFetcher = fetch_vless_subscription,
        node_resolver: Callable[..., Any] = resolve_public_node_servers,
        telegram_probe_function: TelegramProbeFunction = probe_telegram_session,
        clock: Callable[[], datetime] = _now,
        monotonic: Callable[[], float] = time.monotonic,
    ):
        self.paths = paths
        self.paths.ensure()
        self.gateway_factory = gateway_factory
        self.digest_function = digest_function
        self.tunnel_factory = tunnel_factory
        self.openrouter_keygen_function = openrouter_keygen_function
        self.transport_factory = transport_factory
        self.keygen_function = keygen_function
        self.subscription_fetcher = subscription_fetcher
        self.node_resolver = node_resolver
        self.telegram_probe_function = telegram_probe_function
        self._vpn_runtime = vpn_runtime_factory(self.paths.private_dir)
        self.clock = clock
        self.monotonic = monotonic
        self.state_lock = asyncio.Lock()
        self.run_lock = asyncio.Lock()
        self.vpn_lock = asyncio.Lock()
        self.revoked = asyncio.Event()
        self._run_task: Optional[asyncio.Task[Any]] = None
        self._active_run_task: Optional[asyncio.Task[Any]] = None
        self._vpn_repair_task: Optional[asyncio.Task[Any]] = None
        self._external_tasks: set[asyncio.Task[Any]] = set()
        self._vpn_repair_state = "idle"
        self._vpn_repair_attempted = 0
        self._vpn_repair_error_type: Optional[str] = None
        self._telegram_stall_ticks = 0
        self._vpn_reresolve_after_mono: Optional[float] = None
        self._last_attempt: Optional[tuple[int, float]] = None
        # Утренняя пометка прочитанным выполнена за (source_id, набор чатов,
        # digest_date). Хранится только в памяти: после рестарта внутри окна
        # пометка и её лимит попыток начинаются заново, а durable-метка потребовала бы нового поля в
        # watch_state, набор полей которого закрыт ради отката на 0.2.12.
        # Набор чатов входит в ключ, чтобы чат, принятый расширением после
        # утренней пометки, был помечен в том же окне.
        self._read_ack_done: Optional[tuple] = None
        # (ключ дня, попыток с ответом Telegram, тиков всего). Живёт и
        # сбрасывается вместе с `_read_ack_done`; любой исчерпанный лимит
        # закрывает день.
        self._read_ack_attempts: Optional[tuple] = None
        # В watch_state подтверждена только группа. После обновления или
        # рестарта в ближайшем разрешённом проходе заново проверяем темы.
        self._topics_confirmed: Dict[int, int] = {}
        # Pre-lock Telegram metadata access has no authenticated server clock.
        # A single in-process monotonic lease prevents wall-clock rollback from
        # extending setup; restart before chat lock therefore fails closed.
        self._setup_deadline_mono: Optional[float] = None
        # This non-secret marker survives backup while StringSession does not.
        # Restoring config alone must not make a possibly live remote session
        # look revoked merely because its local credential is absent.
        if (self.paths.telegram_session_outstanding.exists()
                and not self.paths.telegram_session.exists()):
            self._write_revocation_warning()
        self._write_status(last_result="starting")

    def _write_revocation_warning(self) -> None:
        atomic_write_json(self.paths.revocation_warning, {
            "schema": REVOCATION_WARNING_SCHEMA,
            "warning": "TelegramLogoutUnconfirmed",
            "created_at": self.clock().astimezone(timezone.utc).isoformat(
                timespec="seconds").replace("+00:00", "Z"),
        })

    def _mark_session_outstanding(self) -> None:
        if self.paths.telegram_session_outstanding.exists():
            return
        atomic_write_json(self.paths.telegram_session_outstanding, {
            "schema": SESSION_OUTSTANDING_SCHEMA,
            "outstanding": True,
            "created_at": self.clock().astimezone(timezone.utc).isoformat(
                timespec="seconds").replace("+00:00", "Z"),
        })

    async def _bounded_external(self, awaitable: Awaitable[Any], timeout: float) -> Any:
        """Give every network/keygen operation an absolute cancellable deadline."""
        task = asyncio.ensure_future(awaitable)
        self._external_tasks.add(task)
        try:
            return await asyncio.wait_for(task, timeout=timeout)
        finally:
            self._external_tasks.discard(task)

    async def _cancel_active_operations(self) -> None:
        """Overtake setup and runtime work before reset removes credentials."""
        current = asyncio.current_task()
        targets = {
            task for task in (
                self._active_run_task,
                self._run_task,
                self._vpn_repair_task,
                *tuple(self._external_tasks),
            )
            if task is not None and task is not current and not task.done()
        }
        for task in targets:
            task.cancel()
        if targets:
            await asyncio.gather(*targets, return_exceptions=True)

    @staticmethod
    def _validate_vpn_node(node: Any) -> Dict[str, Any]:
        if not isinstance(node, dict) or set(node) != {
                "type", "server", "port", "uuid", "network", "tls",
                "servername", "client-fingerprint", "reality-opts", "flow", "udp"}:
            raise ValueError("stored Telegram VPN node is invalid")
        if (node.get("network") != "tcp"
                or node.get("flow") != "xtls-rprx-vision"
                or node.get("udp") is not False
                or not isinstance(node.get("reality-opts"), dict)
                or set(node["reality-opts"]) != {"public-key", "short-id"}):
            raise ValueError("stored Telegram VPN node is invalid")
        # The runtime validator is a second, independent boundary before exec.
        render_mihomo_config(node)
        return node

    @staticmethod
    def _take_node_origin(value: Any) -> tuple:
        """Отделить имя хоста от узла.

        Набор ключей узла сверяется строгим множеством, поэтому транспортный
        ключ обязан быть снят ДО валидации. Узел без ключа — это узел из
        старой версии или из теста: тогда имени просто нет."""
        if not isinstance(value, dict):
            return value, None
        node = dict(value)
        origin = node.pop(ORIGIN_KEY, None)
        if origin is not None and (
                not isinstance(origin, str) or not _valid_dns_hostname(origin)):
            origin = None
        return node, origin

    def _write_node_origin(self, origin: Optional[str]) -> None:
        """Сохранить имя хоста активного узла — или убрать протухшее.

        Файл пишется РЯДОМ с узлом и всегда после него: имя без узла
        бесполезно, а имя от прежнего узла хуже, чем его отсутствие — по нему
        авторезолв переехал бы на чужой адрес."""
        if origin is None:
            unlink_atomic_material((self.paths.vpn_node_origin,))
            return
        atomic_write_json(
            self.paths.vpn_node_origin, {"hostname": origin}, 0o600)

    def _read_node_origin(self) -> Optional[str]:
        try:
            value = read_json(self.paths.vpn_node_origin, max_bytes=4 * 1024)
        except (FileNotFoundError, ValueError, OSError):
            return None
        if not isinstance(value, dict) or set(value) != {"hostname"}:
            return None
        hostname = value["hostname"]
        if not isinstance(hostname, str) or not _valid_dns_hostname(hostname):
            return None
        return hostname

    def _load_vpn_node(self) -> Dict[str, Any]:
        if not self.paths.vpn_active_node.exists():
            if self.paths.settings.exists():
                raise VPNMigrationRequiredError(
                    "factory reset is required to configure the Telegram VPN")
            raise RuntimeError("Telegram VPN is not configured")
        return self._validate_vpn_node(
            read_json(self.paths.vpn_active_node, max_bytes=16 * 1024))

    async def _start_vpn_node(self, node: Dict[str, Any]) -> None:
        async with self.vpn_lock:
            # This also reaps a child which died after an earlier successful start.
            await self._vpn_runtime.stop()
            await self._vpn_runtime.start(node)
            self._vpn_runtime.ensure_alive()

    async def _ensure_vpn(self) -> None:
        async with self.vpn_lock:
            if getattr(self._vpn_runtime, "ready", False):
                self._vpn_runtime.ensure_alive()
                return
            node = self._load_vpn_node()
            await self._vpn_runtime.stop()
            await self._vpn_runtime.start(node)
            self._vpn_runtime.ensure_alive()

    async def _stop_vpn(self) -> None:
        async with self.vpn_lock:
            await self._vpn_runtime.stop()

    def _require_no_revocation_warning(self) -> None:
        if self.paths.revocation_warning.exists():
            raise RuntimeError("manual Telegram device revocation is required")

    def _capture_epoch(self) -> asyncio.Event:
        self._require_no_revocation_warning()
        epoch = self.revoked
        if epoch.is_set():
            raise RuntimeError("factory reset is in progress")
        return epoch

    def _require_current_epoch(self, epoch: asyncio.Event) -> None:
        self._require_no_revocation_warning()
        if epoch is not self.revoked or epoch.is_set():
            raise RuntimeError("factory reset is in progress")

    def _gateway(self, credentials: Dict[str, Any]):
        # Even a missed caller-side readiness check cannot construct a direct
        # Telegram client: gateway creation itself requires the SOCKS child.
        self._vpn_runtime.ensure_alive()
        return self.gateway_factory(
            credentials["telegram_api_id"], credentials["telegram_api_hash"], {
                "proxy_type": "socks5",
                "addr": MIHOMO_SOCKS_HOST,
                "port": MIHOMO_SOCKS_PORT,
                "rdns": True,
            })

    def _session_text(self) -> str:
        if not self.paths.telegram_session.exists():
            return ""
        raw = self.paths.telegram_session.read_text(encoding="ascii").strip()
        if len(raw) > 8192:
            raise ValueError("Telegram session exceeds size limit")
        return raw

    def _save_session(self, value: str) -> None:
        if not isinstance(value, str) or not value or len(value) > 8192 or "\n" in value:
            raise ValueError("Telegram session is invalid")
        atomic_write_bytes(self.paths.telegram_session, value.encode("ascii"), 0o600)

    def _base_status(self) -> Dict[str, Any]:
        status: Dict[str, Any] = {
            "schema": "sunny.personal-chats.local-status.v2",
            "phase": "fresh",
            "configured": False,
            "chat_locked": False,
            "consent_active": False,
            "pending_digest_upload": self.paths.pending.exists(),
            "pending_monitor_upload": self.paths.monitor_pending.exists(),
            "source_id": None,
            "chats": [],
            "monitoring_phase": "not_selected",
            "activation_required": False,
            "monitoring_active": False,
            "upload_public_key": None,
            "upload_key_fingerprint": None,
            "openrouter_public_key": None,
            "model": None,
            "upload_target": None,
            "consent_expires_at": None,
            "phone_masked": None,
            "dialogs": [],
            "selection_id": None,
            "last_run_at": None,
            "last_result": None,
            "last_error_type": None,
            "last_message_count": None,
            "last_through_message_id": None,
            "failed_chat_count": 0,
            "read_ack_result": None,
            "read_ack_error_type": None,
            "revocation_required": self.paths.revocation_warning.exists(),
            "vpn_configured": self.paths.vpn_active_node.exists(),
            "vpn_ready": bool(getattr(self._vpn_runtime, "ready", False)),
            "vpn_migration_required": (
                self.paths.settings.exists()
                and not self.paths.vpn_active_node.exists()
            ),
            "vpn_repairing": self._vpn_repair_state in {
                "fetching", "waiting_for_run", "testing",
            },
            "vpn_repair_state": self._vpn_repair_state,
            "vpn_repair_attempted": self._vpn_repair_attempted,
            "vpn_repair_error_type": self._vpn_repair_error_type,
            "telegram_stall_ticks": self._telegram_stall_ticks,
            "vpn_node_origin_known": self._read_node_origin() is not None,
            "subscription_route": False,
        }
        if self.paths.settings.exists():
            try:
                settings = load_settings(self.paths)
                # Миграция допускается только после полной проверки канона.
                # Иначе несоответствие durable lock-маркера превращало
                # конструктор в отказ до status/recovery (task 259).
                settings = migrate_opus_48_model(self.paths)
                status.update(
                    phase=settings["phase"],
                    configured=True,
                    chat_locked=settings["chat_locked"],
                    consent_active=(
                        consent_active(settings, self.clock())
                        if settings["chat_locked"]
                        else self._setup_consent_active(settings)
                    ),
                )
                if settings["chat_locked"]:
                    display = self._chat_display_map(settings)
                    chats = [
                        {"chat_id": row["chat_id"], "title": row["title"],
                         "kind": row["peer"]["kind"],
                         "display": display[row["chat_id"]]}
                        for row in settings["chats"]
                    ]
                    monitoring_phase = "activation_required"
                    if self.paths.watch_state.exists():
                        watch = read_json(self.paths.watch_state, max_bytes=64 * 1024)
                        if watch.get("schema") == WATCH_STATE_SCHEMA:
                            monitoring_phase = str(watch.get("phase"))
                    status.update(
                        source_id=settings["source_id"],
                        chats=chats,
                        digest_rich=self._digest_rich(),
                        monitoring_phase=monitoring_phase,
                        activation_required=not self.paths.watch_state.exists(),
                        monitoring_active=monitoring_phase == "active",
                        upload_public_key=settings["upload_public_key"],
                        upload_key_fingerprint=settings["upload_key_fingerprint"],
                        model=settings["openrouter_model"],
                        upload_target=(
                            f'{settings["upload"]["user"]}@{settings["upload"]["host"]}:'
                            f'{settings["upload"]["port"]}'
                        ),
                        consent_expires_at=settings["consent"]["expires_at"],
                        # Звено подписки включено согласием V2 и только им.
                        subscription_route=subscription_consented(
                            settings, self.clock()),
                    )
                elif (status["consent_active"]
                      and settings["phase"] == "dialogs_listed"
                      and self.paths.dialog_candidates.exists()):
                    selection_id, candidates = _load_dialog_candidates(self.paths)
                    status["selection_id"] = selection_id
                    status["dialogs"] = [row.as_ui_dict() for row in candidates]
                if self.paths.setup_state.exists():
                    setup = read_json(self.paths.setup_state, max_bytes=16 * 1024)
                    if isinstance(setup.get("phone_masked"), str):
                        status["phone_masked"] = setup["phone_masked"]
            except Exception as exc:
                status.update(phase="error", last_error_type=type(exc).__name__)
        if self.paths.openrouter_public_key.exists():
            try:
                status["openrouter_public_key"] = (
                    self.paths.openrouter_public_key.read_text(encoding="ascii").strip())
            except OSError:
                pass
        if self.paths.status.exists():
            try:
                previous = read_json(self.paths.status, max_bytes=16 * 1024)
                # Исход утренней пометки прочитанным переносится между
                # тиками: остальные сутки тики пустые ("idle"), и без
                # переноса интерфейс забывал бы утренний результат через
                # пять минут.
                for key in (
                    "last_run_at", "last_result", "last_error_type",
                    "last_message_count", "last_through_message_id",
                    "failed_chat_count", "recent_runs",
                    "read_ack_result", "read_ack_error_type",
                    "last_digest_failure", "last_subscription_failure",
                ):
                    if key in previous:
                        status[key] = previous[key]
            except Exception:
                pass
        if self.paths.revocation_warning.exists():
            try:
                warning = read_json(self.paths.revocation_warning, max_bytes=4096)
                if (set(warning) == {"schema", "warning", "created_at"}
                        and warning.get("schema") == REVOCATION_WARNING_SCHEMA
                        and warning.get("warning") == "TelegramLogoutUnconfirmed"):
                    parse_utc(warning.get("created_at"), "revocation created_at")
                    status["revocation_required"] = True
                    status["last_error_type"] = "TelegramLogoutUnconfirmed"
                else:
                    status.update(phase="error", revocation_required=True,
                                  last_error_type="RevocationWarningInvalid")
            except Exception:
                status.update(phase="error", revocation_required=True,
                              last_error_type="RevocationWarningInvalid")
            # This is the only actionable state. Hide restored or corrupt setup
            # metadata until the operator has handled the remote Telegram device.
            status.update(
                phase="fresh", configured=False, chat_locked=False,
                consent_active=False, pending_digest_upload=False,
                pending_monitor_upload=False, source_id=None, chats=[],
                monitoring_phase="not_selected", activation_required=False,
                monitoring_active=False,
                upload_public_key=None, upload_key_fingerprint=None, model=None,
                upload_target=None, consent_expires_at=None, phone_masked=None,
                dialogs=[], selection_id=None, revocation_required=True,
                subscription_route=False,
            )
        # A locked runtime status must never expose dialog candidates or setup state.
        if status["chat_locked"]:
            status["dialogs"] = []
            status["selection_id"] = None
            status["phone_masked"] = None
        return status

    def _write_status(self, **changes: Any) -> Dict[str, Any]:
        status = self._base_status()
        status.update(changes)
        if "last_result" in changes:
            status["recent_runs"] = self._append_recent_run(status, changes)
        allowed = {
            "schema", "phase", "configured", "chat_locked", "consent_active",
            "pending_digest_upload", "pending_monitor_upload", "source_id", "chats",
            "monitoring_phase", "activation_required", "monitoring_active",
            "upload_public_key", "upload_key_fingerprint",
            "model", "upload_target", "consent_expires_at",
            "phone_masked", "dialogs", "selection_id", "last_run_at", "last_result",
            "last_error_type", "last_message_count", "last_through_message_id",
            "failed_chat_count", "revocation_required", "recent_runs",
            "read_ack_result", "read_ack_error_type", "last_digest_failure",
            "last_subscription_failure", "subscription_route",
            "digest_rich",
            "openrouter_public_key",
            "vpn_configured", "vpn_ready", "vpn_migration_required",
            "vpn_repairing", "vpn_repair_state", "vpn_repair_attempted",
            "vpn_repair_error_type", "telegram_stall_ticks",
            "vpn_node_origin_known",
        }
        status = {key: status.get(key) for key in allowed}
        atomic_write_json(self.paths.status, status, 0o600)
        atomic_write_bytes(self.paths.heartbeat, b"ok\n", 0o600)
        return status

    def _append_recent_run(
        self, status: Dict[str, Any], changes: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        """Кольцевой журнал последних прогонов для интерфейса.

        Статус описывает ТОЛЬКО последний тик и перезаписывается каждую
        минуту, поэтому редкая ошибка живёт один тик и к утру затёрта: в
        августе 2026 разбор падающего digest занял день ровно потому, что
        `last_result` приходилось ловить вручную в нужную минуту. Здесь
        хранится только служебное — время, исход, тип исключения и счётчики;
        ни текста дайджеста, ни сообщений, ни имён чатов.

        Запись строится из `changes`, а не из накопленного статуса: тот
        наследует поля предыдущего прогона, и событие «starting» после ночного
        падения получило бы его время и его тип ошибки — журнал показывал бы
        отказ, которого не было."""
        previous = status.get("recent_runs")
        if not isinstance(previous, list):
            previous = []
        entry = {
            # Своё время события. `last_run_at` обновляют только писатели из
            # run_once, поэтому «starting», ремонт VPN и смена конфигурации
            # унаследовали бы чужой штамп.
            "at": changes.get("last_run_at") or self.clock().isoformat(),
            "result": changes.get("last_result"),
            "error_type": changes.get("last_error_type"),
            # Только метка `код:уточнение` (без id генерации и токенов), чтобы
            # одинаковые отказы по-прежнему схлопывались в одну запись.
            "error_detail": changes.get("last_error_detail"),
            "message_count": changes.get("last_message_count"),
            "failed_chat_count": changes.get("failed_chat_count"),
        }
        kept = [row for row in previous if isinstance(row, dict)]
        # Подряд идущие одинаковые исходы схлопываются в один со счётчиком:
        # иначе двадцать записей журнала занимает один digest_cooldown, а
        # редкая ошибка вытесняется ещё до того, как её увидят. Счётчики
        # входят в ключ намеренно: тик, где отвалились все peer'ы, обязан
        # порвать серию, иначе он исчезнет ровно как раньше.
        collapse_keys = ("result", "error_type", "error_detail",
                         "message_count", "failed_chat_count")
        if kept and all(kept[-1].get(key) == entry[key] for key in collapse_keys):
            last = dict(kept[-1])
            count = last.get("repeated")
            if not isinstance(count, int) or isinstance(count, bool) or count < 1:
                # значение пришло из файла статуса — доверять ему нельзя:
                # строка вместо числа роняла бы планировщик на int()
                count = 1
            last["repeated"] = min(count + 1, 10 ** 6)
            last["at"] = entry["at"]
            kept[-1] = last
        else:
            kept.append(entry)
        return kept[-RECENT_RUNS_LIMIT:]

    async def public_status(self) -> Dict[str, Any]:
        return self._write_status()

    def _setup_consent_active(self, settings: Dict[str, Any]) -> bool:
        return (
            consent_active(settings, self.clock())
            and self._setup_deadline_mono is not None
            and self.monotonic() < self._setup_deadline_mono
        )

    def _require_setup_consent(self, settings: Dict[str, Any]) -> None:
        if not self._setup_consent_active(settings):
            raise RuntimeError("setup consent is expired")

    async def configure(self, data: Dict[str, Any]) -> Dict[str, Any]:
        async with self.state_lock:
            if (self.paths.revocation_warning.exists()
                    or self.paths.telegram_session_outstanding.exists()):
                raise RuntimeError(
                    "manual Telegram device revocation must be acknowledged first")
            if (self.paths.chat_locked.exists() or self.paths.settings.exists()
                    or self.paths.credentials.exists()
                    or self.paths.vpn_active_node.exists()):
                raise RuntimeError("factory reset is required before configuration")
            epoch = self._capture_epoch()
            settings, credentials, known_host, subscription_url = validate_configure(
                data, self.clock())
            try:
                nodes = await self._bounded_external(
                    self.subscription_fetcher(subscription_url),
                    VPN_SUBSCRIPTION_TIMEOUT_S,
                )
                self._require_current_epoch(epoch)
                if not isinstance(nodes, list) or not nodes:
                    raise RuntimeError("Telegram VPN subscription is empty")
                node, origin = self._take_node_origin(nodes[0])
                node = self._validate_vpn_node(node)
                await self._start_vpn_node(node)
                self._require_current_epoch(epoch)
                atomic_write_json(self.paths.vpn_active_node, node, 0o600)
                self._write_node_origin(origin)
                save_initial_config(self.paths, settings, credentials, known_host)
            except BaseException:
                try:
                    try:
                        await self._stop_vpn()
                    except BaseException:
                        # Preserve the configure failure after the supervised
                        # child has completed its own non-cancellable cleanup.
                        pass
                finally:
                    unlink_atomic_material((
                        self.paths.vpn_active_node,
                        self.paths.vpn_node_origin,
                        self.paths.credentials,
                        self.paths.known_hosts,
                        self.paths.settings,
                    ))
                    self.paths.remove_empty_vpn_dir()
                raise
            self._setup_deadline_mono = self.monotonic() + SETUP_CONSENT_LEASE_S
            return self._write_status(last_result="configured", last_error_type=None)

    async def replace_vpn(self, source: Any) -> Dict[str, Any]:
        """Queue a locked-session VPN replacement without persisting its URL."""
        subscription_url = validate_subscription_url(source)
        async with self.state_lock:
            epoch = self._capture_epoch()
            settings = load_settings(self.paths)
            if (
                not settings["chat_locked"]
                or settings["phase"] != "chat_locked"
                or not self.paths.chat_locked.exists()
            ):
                raise RuntimeError("VPN replacement requires locked chats")
            self._load_vpn_node()
            load_credentials(self.paths)
            if not self._session_text():
                raise RuntimeError("Telegram session is unavailable")
            if (
                self._vpn_repair_task is not None
                and not self._vpn_repair_task.done()
            ):
                raise RuntimeError("VPN replacement is already running")
            self._vpn_repair_state = "fetching"
            self._vpn_repair_attempted = 0
            self._vpn_repair_error_type = None
            # Accepted status is persisted BEFORE the task exists: a local
            # status/heartbeat write failure makes the IPC call fail, and a
            # caller that got an error must not discover later that the route
            # was replaced anyway by a task nobody acknowledged.
            try:
                accepted = self._write_status(
                    last_result="vpn_repairing", last_error_type=None)
            except BaseException:
                self._vpn_repair_state = "idle"
                self._vpn_repair_attempted = 0
                self._vpn_repair_error_type = None
                raise
            self._vpn_repair_task = asyncio.create_task(
                self._run_vpn_repair(subscription_url, epoch))
            return accepted

    async def _run_vpn_repair(
        self, subscription_url: str, epoch: asyncio.Event,
    ) -> None:
        current = asyncio.current_task()
        try:
            nodes = await self._bounded_external(
                self.subscription_fetcher(subscription_url),
                VPN_SUBSCRIPTION_TIMEOUT_S,
            )
            # The bearer URL is no longer needed after the killable fetcher
            # returns.  Only sanitized candidate dictionaries continue.
            subscription_url = ""
            self._require_current_epoch(epoch)
            self._vpn_repair_state = "waiting_for_run"
            self._write_status(
                last_result="vpn_repairing", last_error_type=None)
            await self._replace_vpn_nodes(nodes, epoch)
        except asyncio.CancelledError:
            self._vpn_repair_state = "idle"
            self._vpn_repair_error_type = None
            raise
        except Exception as exc:
            self._vpn_repair_state = "failed"
            if isinstance(exc, VPNRollbackError):
                error_type = "VPNRollbackError"
            elif isinstance(exc, TelegramSessionUnauthorized):
                error_type = "TelegramSessionUnauthorized"
            elif isinstance(exc, asyncio.TimeoutError):
                error_type = "VPNRepairTimeout"
            else:
                error_type = "VPNRepairFailed"
            self._vpn_repair_error_type = error_type
            try:
                self._write_status(
                    last_result="vpn_repair_failed",
                    last_error_type=error_type,
                )
            except Exception:
                # A background task must never emit a traceback containing
                # transport internals merely because status persistence failed.
                pass
        else:
            self._vpn_repair_state = "succeeded"
            self._vpn_repair_error_type = None
            try:
                self._write_status(
                    last_result="vpn_repaired", last_error_type=None)
            except Exception:
                # The new node is already durably committed and E2E-proven.
                # A status write failure must not roll it back.
                pass
        finally:
            subscription_url = ""
            if self._vpn_repair_task is current:
                self._vpn_repair_task = None

    async def _run_vpn_reresolve(self, epoch: asyncio.Event) -> None:
        """Переехать на текущий адрес того же узла после ротации.

        Провайдер ротирует Primary IP по расписанию, а приложение держит
        IP-литерал: имя резолвится один раз, при настройке. После ротации
        Telegram молча пропадает до ручной замены узла — инцидент 13–16.08 и
        снова 19.08. Подписка на диске не хранится (bearer-секрет), поэтому
        перефетчить её нельзя; зато имя хоста не секрет и лежит рядом с узлом.

        Дальше работает тот же путь, что и у ручной замены: кандидат
        поднимается, проверяется probe'ом авторизации через SOCKS и
        коммитится, только если Telegram на нём ожил. Старый узел до этого
        байт-в-байт нетронут, а при неудаче возвращается его runtime."""
        current = asyncio.current_task()
        try:
            hostname = self._read_node_origin()
            if hostname is None:
                raise VPNRepairFailed("VPN node origin is unknown")
            async with self.state_lock:
                self._require_current_epoch(epoch)
                old_node = self._load_vpn_node()
            # Резолв синхронный и блокирующий, поэтому уходит в поток. Поток
            # переживёт таймаут, но несёт только DNS-запрос: ни секретов, ни
            # состояния — в отличие от bearer-фетчера, которому нужен
            # killable процесс.
            resolved = await self._bounded_external(
                asyncio.to_thread(
                    self.node_resolver,
                    [{**old_node, "server": hostname}],
                ),
                VPN_RESOLVE_TIMEOUT_S,
            )
            self._require_current_epoch(epoch)
            candidate = resolved[0]
            if candidate["server"] == old_node["server"]:
                # Адрес не менялся — маршрут сломан чем-то другим. Гасить и
                # поднимать тот же узел бессмысленно и только добавит простоя.
                raise VPNRepairFailed("VPN node address did not change")
            self._vpn_repair_state = "waiting_for_run"
            self._write_status(
                last_result="vpn_repairing", last_error_type=None)
            await self._replace_vpn_nodes(
                [{**candidate, ORIGIN_KEY: hostname}], epoch)
        except asyncio.CancelledError:
            self._vpn_repair_state = "idle"
            self._vpn_repair_error_type = None
            raise
        except Exception as exc:
            self._vpn_repair_state = "failed"
            self._vpn_repair_error_type = (
                "VPNRollbackError" if isinstance(exc, VPNRollbackError)
                else type(exc).__name__)
            if (isinstance(exc, asyncio.TimeoutError)
                    and self._vpn_repair_attempted == 0):
                # Не дождались run_lock: тик мёртвого маршрута тянется долго,
                # а попытки не было вовсе. Списать за неё получасовое окно
                # значило бы отложить лечение из-за самой поломки.
                self._vpn_reresolve_after_mono = None
            try:
                self._write_status(
                    last_result="vpn_repair_failed",
                    last_error_type=self._vpn_repair_error_type,
                )
            except Exception:
                # Фоновая задача не имеет права уронить тик из-за неудачной
                # записи статуса.
                pass
        else:
            self._vpn_repair_state = "succeeded"
            self._vpn_repair_error_type = None
            try:
                self._write_status(
                    last_result="vpn_repaired", last_error_type=None)
            except Exception:
                pass
        finally:
            if self._vpn_repair_task is current:
                self._vpn_repair_task = None

    def _note_telegram_stall(self, stalled: bool) -> None:
        """Счётчик подряд идущих тиков с полностью недоступным Telegram."""
        if not stalled:
            self._telegram_stall_ticks = 0
            return
        self._telegram_stall_ticks += 1

    def _note_telegram_contact(
        self, contact: Optional[_TelegramContact],
    ) -> None:
        """Учесть тик в счётчике stall по тому, что ответил сам Telegram.

        Тик без Telegram-операций счётчик не трогает: отказ до первого
        обращения (цепочка приёмника, pending, VPN) о маршруте ничего не
        говорит — ни как провал, ни как успех."""
        if contact is not None and contact.attempted:
            self._note_telegram_stall(not contact.answered)

    def _maybe_start_vpn_reresolve(self) -> bool:
        """Запустить авторезолв, если маршрут выглядит протухшим.

        Гейты намеренно консервативные: авторезолв гасит рабочий маршрут,
        поэтому он не должен срабатывать ни от одиночного таймаута, ни чаще
        раза в полчаса, ни поверх уже идущей замены узла."""
        if self._telegram_stall_ticks < VPN_STALL_TICKS_BEFORE_RERESOLVE:
            return False
        if (self._vpn_repair_task is not None
                and not self._vpn_repair_task.done()):
            return False
        if self._read_node_origin() is None:
            return False
        now_mono = self.monotonic()
        if (self._vpn_reresolve_after_mono is not None
                and now_mono < self._vpn_reresolve_after_mono):
            return False
        self._vpn_reresolve_after_mono = now_mono + VPN_RERESOLVE_COOLDOWN_S
        self._telegram_stall_ticks = 0
        self._vpn_repair_state = "fetching"
        self._vpn_repair_attempted = 0
        self._vpn_repair_error_type = None
        self._vpn_repair_task = asyncio.create_task(
            self._run_vpn_reresolve(self.revoked))
        return True

    async def _replace_vpn_nodes(
        self, nodes: Any, epoch: asyncio.Event,
    ) -> None:
        acquired = False
        try:
            await asyncio.wait_for(
                self.run_lock.acquire(),
                timeout=VPN_REPAIR_RUN_LOCK_TIMEOUT_S,
            )
            acquired = True
            async with self.state_lock:
                self._require_current_epoch(epoch)
                settings = load_settings(self.paths)
                if (
                    not settings["chat_locked"]
                    or settings["phase"] != "chat_locked"
                    or not self.paths.chat_locked.exists()
                ):
                    raise RuntimeError("VPN replacement requires locked chats")
                old_node = self._load_vpn_node()
                old_bytes = self.paths.vpn_active_node.read_bytes()
                credentials = load_credentials(self.paths)
                session = self._session_text()
                if not session:
                    raise RuntimeError("Telegram session is unavailable")

            if not isinstance(nodes, list) or not nodes:
                raise VPNRepairFailed("VPN subscription is empty")
            old_key = canonical_json_bytes(old_node)
            candidates: List[Dict[str, Any]] = []
            origins: List[Optional[str]] = []
            seen = {old_key}
            for value in nodes:
                candidate, origin = self._take_node_origin(value)
                candidate = self._validate_vpn_node(candidate)
                key = canonical_json_bytes(candidate)
                if key in seen:
                    continue
                seen.add(key)
                if len(candidates) < VPN_REPAIR_MAX_CANDIDATES:
                    candidates.append(candidate)
                    origins.append(origin)
            if not candidates:
                raise VPNRepairFailed("VPN subscription has no new candidates")
            await asyncio.wait_for(
                self._test_vpn_candidates(
                    candidates, old_bytes, old_node,
                    credentials, session, epoch, origins,
                ),
                timeout=VPN_REPAIR_TEST_TIMEOUT_S,
            )
        finally:
            if acquired:
                self.run_lock.release()

    async def _test_vpn_candidates(
        self,
        candidates: List[Dict[str, Any]],
        old_bytes: bytes,
        old_node: Dict[str, Any],
        credentials: Dict[str, Any],
        session: str,
        epoch: asyncio.Event,
        origins: List[Optional[str]],
    ) -> None:
        runtime_touched = False
        committed = False
        try:
            self._require_current_epoch(epoch)
            # stop() may physically reap the child before a late cleanup error;
            # rollback must run even when that await itself raises.
            runtime_touched = True
            await self._stop_vpn()
            self._vpn_repair_state = "testing"
            for candidate, origin in zip(candidates, origins):
                self._require_current_epoch(epoch)
                self._vpn_repair_attempted += 1
                self._write_status(
                    last_result="vpn_repairing", last_error_type=None)
                try:
                    await self._start_vpn_node(candidate)
                    authorized = await self.telegram_probe_function(
                        credentials["telegram_api_id"],
                        credentials["telegram_api_hash"],
                        session,
                        epoch,
                    )
                except Exception:
                    continue
                self._require_current_epoch(epoch)
                if not authorized:
                    # A different route cannot repair a revoked auth key.
                    raise TelegramSessionUnauthorized(
                        "Telegram session is unauthorized")
                try:
                    self._vpn_runtime.ensure_alive()
                except Exception:
                    continue
                async with self.state_lock:
                    self._require_current_epoch(epoch)
                    if self.paths.vpn_active_node.read_bytes() != old_bytes:
                        raise RuntimeError("Telegram VPN node changed concurrently")
                    atomic_write_json(
                        self.paths.vpn_active_node, candidate, 0o600)
                    # Имя хоста пишется под тем же lock'ом и сразу за узлом:
                    # разъехавшись, они дали бы авторезолв на чужой адрес.
                    self._write_node_origin(origin)
                committed = True
                return
            raise VPNRepairFailed("no working Telegram VPN node was found")
        except BaseException as primary:
            if runtime_touched and not committed:
                cleanup = asyncio.create_task(
                    self._restore_previous_vpn(old_bytes, old_node, epoch))
                cleanup_cancelled = False
                while not cleanup.done():
                    try:
                        await asyncio.shield(cleanup)
                    except asyncio.CancelledError:
                        cleanup_cancelled = True
                try:
                    cleanup.result()
                except Exception:
                    if isinstance(primary, asyncio.CancelledError) or epoch.is_set():
                        raise asyncio.CancelledError
                    raise VPNRollbackError(
                        "previous Telegram VPN could not be restored") from None
                if cleanup_cancelled:
                    raise asyncio.CancelledError
            raise

    async def _restore_previous_vpn(
        self,
        old_bytes: bytes,
        old_node: Dict[str, Any],
        epoch: asyncio.Event,
    ) -> None:
        try:
            await self._stop_vpn()
        except Exception:
            # _start_vpn_node performs another supervised stop before start.
            pass
        if epoch is not self.revoked or epoch.is_set():
            return
        restore_error = False
        try:
            try:
                current = self.paths.vpn_active_node.read_bytes()
            except FileNotFoundError:
                current = None
            if current != old_bytes:
                atomic_write_bytes(self.paths.vpn_active_node, old_bytes, 0o600)
        except Exception:
            restore_error = True
        try:
            self._require_current_epoch(epoch)
            await self._start_vpn_node(old_node)
            if epoch is not self.revoked or epoch.is_set():
                await self._stop_vpn()
                return
        except asyncio.CancelledError:
            raise
        except Exception:
            restore_error = True
        if restore_error:
            raise VPNRollbackError(
                "previous Telegram VPN could not be restored")

    async def send_code(self, phone: Any) -> Dict[str, Any]:
        async with self.state_lock:
            epoch = self._capture_epoch()
            settings = load_settings(self.paths)
            if settings["chat_locked"] or settings["phase"] != "configured":
                raise RuntimeError("send_code is not allowed in this phase")
            self._require_setup_consent(settings)
            if not isinstance(phone, str) or not re.fullmatch(r"\+[0-9]{7,15}", phone):
                raise ValueError("phone must use international +digits format")
            await self._ensure_vpn()
            self._require_current_epoch(epoch)
            # Arm before the first authorization network call. There is no
            # transaction with Telegram: a false-positive manual device check
            # after a crash is safer than an untracked live session.
            self._mark_session_outstanding()
            credentials = load_credentials(self.paths)
            session, phone_code_hash = await self._bounded_external(
                self._gateway(credentials).send_code(self._session_text(), phone),
                TELEGRAM_SETUP_TIMEOUT_S,
            )
            self._require_current_epoch(epoch)
            self._save_session(session)
            self._require_setup_consent(settings)
            atomic_write_json(self.paths.setup_state, {
                "phone": phone,
                "phone_masked": _masked_phone(phone),
                "phone_code_hash": phone_code_hash,
            })
            settings["phase"] = "code_sent"
            atomic_write_json(self.paths.settings, settings)
            return self._write_status(last_result="code_sent", last_error_type=None)

    async def submit_code(self, code: Any) -> Dict[str, Any]:
        async with self.state_lock:
            epoch = self._capture_epoch()
            settings = load_settings(self.paths)
            if settings["chat_locked"] or settings["phase"] != "code_sent":
                raise RuntimeError("submit_code is not allowed in this phase")
            self._require_setup_consent(settings)
            if not isinstance(code, str) or not re.fullmatch(r"[0-9]{3,8}", code):
                raise ValueError("Telegram code is invalid")
            setup = read_json(self.paths.setup_state, max_bytes=16 * 1024)
            credentials = load_credentials(self.paths)
            await self._ensure_vpn()
            self._require_current_epoch(epoch)
            session, needs_password = await self._bounded_external(
                self._gateway(credentials).submit_code(
                    self._session_text(), setup["phone"], code,
                    setup["phone_code_hash"],
                ),
                TELEGRAM_SETUP_TIMEOUT_S,
            )
            self._require_current_epoch(epoch)
            self._save_session(session)
            self._require_setup_consent(settings)
            settings["phase"] = "password_required" if needs_password else "authenticated"
            atomic_write_json(self.paths.settings, settings)
            if not needs_password:
                safe_unlink(self.paths.setup_state)
            return self._write_status(
                last_result="password_required" if needs_password else "authenticated",
                last_error_type=None,
            )

    async def submit_password(self, password: Any) -> Dict[str, Any]:
        async with self.state_lock:
            epoch = self._capture_epoch()
            settings = load_settings(self.paths)
            if settings["chat_locked"] or settings["phase"] != "password_required":
                raise RuntimeError("submit_password is not allowed in this phase")
            self._require_setup_consent(settings)
            if not isinstance(password, str) or not 1 <= len(password) <= 512:
                raise ValueError("Telegram 2FA password is invalid")
            credentials = load_credentials(self.paths)
            await self._ensure_vpn()
            self._require_current_epoch(epoch)
            session = await self._bounded_external(
                self._gateway(credentials).submit_password(
                    self._session_text(), password),
                TELEGRAM_SETUP_TIMEOUT_S,
            )
            self._require_current_epoch(epoch)
            self._save_session(session)
            self._require_setup_consent(settings)
            settings["phase"] = "authenticated"
            atomic_write_json(self.paths.settings, settings)
            safe_unlink(self.paths.setup_state)
            return self._write_status(last_result="authenticated", last_error_type=None)

    async def resolve_chat_links(self, links: Any) -> Dict[str, Any]:
        async with self.state_lock:
            epoch = self._capture_epoch()
            settings = load_settings(self.paths)
            # The durable phase is committed before dialog enumeration. A failed or
            # interrupted attempt therefore cannot silently enumerate again.
            if settings["chat_locked"] or self.paths.chat_locked.exists():
                raise RuntimeError("chat link resolution is disabled for the locked session")
            if settings["phase"] != "authenticated" or self.paths.dialog_candidates.exists():
                raise RuntimeError("chat link resolution has already been used or is unavailable")
            if not isinstance(links, list) or not 1 <= len(links) <= MAX_SELECTED_CHATS:
                raise ValueError("1 to 16 message links are required")
            if any(not isinstance(link, str) or not 1 <= len(link) <= 2048
                   for link in links):
                raise ValueError("Telegram message link is invalid")
            locators = [parse_message_link(link) for link in links]
            if len(set(locators)) != len(locators):
                raise ValueError("message links contain a duplicate group locator")
            self._require_setup_consent(settings)
            credentials = load_credentials(self.paths)
            session_text = self._session_text()
            settings["phase"] = "resolving_links"
            atomic_write_json(self.paths.settings, settings)
            await self._ensure_vpn()
            self._require_current_epoch(epoch)
            dialogs = await self._bounded_external(
                self._gateway(credentials).resolve_message_links(
                    session_text, links),
                TELEGRAM_DIALOG_TIMEOUT_S,
            )
            self._require_current_epoch(epoch)
            self._require_setup_consent(settings)
            dialogs = [
                DialogCandidate.from_private_dict(candidate.as_private_dict())
                for candidate in dialogs
            ]
            if len(dialogs) != len(links):
                raise RuntimeError("Telegram did not resolve every message link")
            if len({candidate.chat_id for candidate in dialogs}) != len(dialogs):
                raise RuntimeError("Telegram resolved duplicate group candidates")
            selection_id = new_source_id()
            atomic_write_json(self.paths.dialog_candidates, {
                "schema": DIALOG_CANDIDATES_SCHEMA,
                "selection_id": selection_id,
                "dialogs": [candidate.as_private_dict() for candidate in dialogs]
            })
            settings["phase"] = "dialogs_listed"
            atomic_write_json(self.paths.settings, settings)
            return self._write_status(
                last_result="message_links_resolved", last_error_type=None)

    async def select_chats(self, selection: Any) -> Dict[str, Any]:
        async with self.state_lock:
            epoch = self._capture_epoch()
            settings = load_settings(self.paths)
            if settings["chat_locked"] or self.paths.chat_locked.exists():
                raise RuntimeError("chats are already permanently locked for this session")
            if settings["phase"] != "dialogs_listed":
                raise RuntimeError("select_chats is not allowed in this phase")
            if not isinstance(selection, dict) or set(selection) != {
                    "selection_id", "chat_ids"}:
                raise ValueError("chat selection is invalid")
            selection_id = selection.get("selection_id")
            chat_ids = selection.get("chat_ids")
            if not isinstance(selection_id, str):
                raise ValueError("chat selection is invalid")
            if not isinstance(chat_ids, list) or not 1 <= len(chat_ids) <= MAX_SELECTED_CHATS:
                raise ValueError("1 to 16 chats must be selected")
            requested: List[int] = []
            for raw in chat_ids:
                if isinstance(raw, bool):
                    raise ValueError("chat_id is invalid")
                if isinstance(raw, int):
                    chat_id = raw
                elif isinstance(raw, str):
                    try:
                        chat_id = int(raw)
                    except ValueError as exc:
                        raise ValueError("chat_id is invalid") from exc
                    if raw != str(chat_id):
                        raise ValueError("chat_id is invalid")
                else:
                    raise ValueError("chat_id is invalid")
                if chat_id >= 0:
                    raise ValueError("only Telegram groups or supergroups can be selected")
                requested.append(chat_id)
            if len(set(requested)) != len(requested):
                raise ValueError("selected chat_ids must be unique")
            requested.sort()
            stored_selection_id, candidates = _load_dialog_candidates(self.paths)
            if selection_id != stored_selection_id:
                raise ValueError("chat selection is stale")
            by_id = {row.chat_id: row for row in candidates}
            if any(chat_id not in by_id for chat_id in requested):
                raise ValueError("chat_id was not in the one-time dialog list")
            selected = [by_id[chat_id] for chat_id in requested]
            self._require_setup_consent(settings)
            source_id = new_source_id()
            public_key, fingerprint = await self._bounded_external(
                self.keygen_function(self.paths, source_id), KEYGEN_TIMEOUT_S)
            try:
                self._require_current_epoch(epoch)
                self._require_setup_consent(settings)
            except RuntimeError:
                # The real key generator has already created this exact pair.
                # Remove it before returning to dialogs_listed so a confirmed
                # reset/retry cannot be trapped by stale key material.
                unlink_atomic_material((
                    self.paths.upload_key,
                    self.paths.upload_public_key,
                ))
                raise
            settings.update({
                "phase": "chat_locked",
                "chat_locked": True,
                "source_id": source_id,
                "chats": [{
                    "chat_id": row.chat_id,
                    "title": row.title,
                    "peer": row.peer.as_dict(),
                    # The first daily boundary is resolved only after a trusted
                    # receiver gate. Selection never reads Telegram history.
                    "initial_message_id": 0,
                } for row in selected],
                "upload_public_key": public_key,
                "upload_key_fingerprint": fingerprint,
            })
            # Marker first means any crash before settings commit fails closed.
            atomic_write_bytes(self.paths.chat_locked, b"locked\n", 0o600)
            atomic_write_json(self.paths.settings, settings)
            safe_unlink(self.paths.dialog_candidates)
            safe_unlink(self.paths.setup_state)
            self._setup_deadline_mono = None
            return self._write_status(last_result="chat_locked", last_error_type=None)

    async def extend_chats(self, link: Any) -> Dict[str, Any]:
        """Принять чат, который приёмник добавил к набору.

        Порядок именно такой: сначала расширение объявляет СЕРВЕР
        (`extend_chat_set.sh`), и только потом приложение подхватывает. Так
        взломанный Umbrel не может расширить себе доступ сам — набор чатов
        остаётся тем, что решает владелец сервера.

        Приложению нужна ссылка на любое сообщение из нового чата: `access_hash`
        знает только Telegram-клиент, а перечисление диалогов после lock
        закрыто навсегда. Это единственное исключение: одна ссылка, один
        объявленный сервером чат, durable-фаза до сетевого вызова — и лишь
        когда gate уже назвал этот chat_id."""
        async with self.state_lock:
            epoch = self._capture_epoch()
            settings = load_settings(self.paths)
            if not settings["chat_locked"] or not self.paths.chat_locked.exists():
                raise RuntimeError("chat extension requires locked chats")
            if not consent_active(settings, self.clock()):
                raise RuntimeError("consent is expired")
            if not isinstance(link, str) or not 1 <= len(link) <= 2048:
                raise ValueError("Telegram message link is invalid")
            known = [row["chat_id"] for row in settings["chats"]]
            if len(known) >= MAX_SELECTED_CHATS:
                raise RuntimeError("chat set is already at its contractual limit")
            credentials = load_credentials(self.paths)
            session_text = self._session_text()
            if not session_text:
                raise RuntimeError("Telegram session is unavailable")
            source_id = settings["source_id"]

        transport = self.transport_factory(self.paths, dict(settings["upload"]))
        gate, _ = await self._fresh_gate(transport, source_id, known, self.revoked)
        announced = [
            row["chat_id"] for row in gate["monitor"]["cursors"]
            if row["chat_id"] not in set(known)
        ]
        if not announced:
            raise RuntimeError(
                "receiver has not announced a new chat; run extend_chat_set.sh first")

        # До 13.09.2026 маршрут поднимал поминутный тик, и он всегда был жив.
        # Теперь пустые тики VPN не трогают, поэтому после рестарта вне
        # утреннего окна маршрута может не быть — поднимаем его сами, до
        # durable-фазы: отказ здесь не должен оставить её выставленной.
        await self._ensure_vpn()
        self._require_current_epoch(epoch)

        async with self.state_lock:
            self._require_current_epoch(epoch)
            # Фаза фиксируется ДО сетевого вызова: прерванная попытка не должна
            # тихо повторить резолв ещё раз.
            settings = load_settings(self.paths)
            settings["phase"] = "resolving_extension"
            atomic_write_json(self.paths.settings, settings)

        try:
            candidates = await self._bounded_external(
                self._gateway(credentials).resolve_message_links(
                    session_text, [link]),
                TELEGRAM_DIALOG_TIMEOUT_S,
            )
        finally:
            async with self.state_lock:
                settings = load_settings(self.paths)
                settings["phase"] = "chat_locked"
                atomic_write_json(self.paths.settings, settings)

        self._require_current_epoch(epoch)
        if len(candidates) != 1:
            raise RuntimeError("Telegram did not resolve the message link")
        candidate = candidates[0]
        if candidate.chat_id not in set(announced):
            # Ссылка ведёт не туда, что объявил сервер: молча подставить свой
            # чат нельзя — это и был бы обход контроля владельца сервера.
            raise RuntimeError("resolved chat is not the one the receiver announced")

        async with self.state_lock:
            self._require_current_epoch(epoch)
            settings = load_settings(self.paths)
            chats = list(settings["chats"])
            chats.append({
                "chat_id": candidate.chat_id,
                "title": candidate.title,
                "peer": candidate.peer.as_dict(),
                "initial_message_id": 0,
            })
            chats.sort(key=lambda row: row["chat_id"])
            settings["chats"] = validate_locked_chats(chats)
            atomic_write_json(self.paths.settings, settings)
            watch = read_json(self.paths.watch_state, max_bytes=256 * 1024)
            watch["monitor_cursors"] = _extended_cursor_rows(
                watch["monitor_cursors"], candidate.chat_id,
                {"chat_id": candidate.chat_id, "through_message_id": 0},
                [row["chat_id"] for row in settings["chats"]])
            watch["chats"] = _extended_cursor_rows(
                watch["chats"], candidate.chat_id,
                {"chat_id": candidate.chat_id, "scan_through_message_id": 0,
                 "read_pending_through_message_id": 0,
                 "read_acked_through_message_id": 0},
                [row["chat_id"] for row in settings["chats"]])
            watch["pending_extension_chat_ids"] = sorted(
                set(watch.get("pending_extension_chat_ids") or [])
                | {candidate.chat_id})
            atomic_write_json(self.paths.watch_state, watch)
            # Чекпойнт дайджеста сверяется с набором строгим равенством и
            # переписывается только после УСПЕШНОГО выпуска. Не дополнив его
            # здесь, мы получили бы «digest checkpoint chat set is invalid» на
            # первой же строке `_run_digest` — то есть дайджест навсегда.
            if self.paths.acknowledged.exists():
                acknowledged = read_json(
                    self.paths.acknowledged, max_bytes=256 * 1024)
                rows = acknowledged.get("cursors")
                if isinstance(rows, list):
                    acknowledged["cursors"] = _extended_cursor_rows(
                        rows, candidate.chat_id,
                        {"chat_id": candidate.chat_id, "through_message_id": 0},
                        [row["chat_id"] for row in settings["chats"]])
                    atomic_write_json(self.paths.acknowledged, acknowledged)

        triggered = self.trigger_run()
        return self._write_status(
            last_result="chat_extension_accepted", last_error_type=None,
            chats=[row["title"] for row in settings["chats"]],
            run_triggered=triggered,
        )

    async def activate_monitoring(self) -> Dict[str, Any]:
        async with self.state_lock:
            self._capture_epoch()
            settings = load_settings(self.paths)
            if not settings["chat_locked"] or settings["phase"] != "chat_locked":
                raise RuntimeError("monitoring can only be activated for locked chats")
            if not consent_active(settings, self.clock()):
                raise RuntimeError("consent is expired")
            if self.paths.watch_state.exists():
                raise RuntimeError("monitoring activation was already requested")
            atomic_write_json(self.paths.watch_state, {
                "schema": WATCH_STATE_SCHEMA,
                "source_id": settings["source_id"],
                "phase": "activation_requested",
                "monitor_sequence": 0,
                "monitor_content_sha256": None,
                "monitor_cursors": [
                    {"chat_id": row["chat_id"], "through_message_id": 0}
                    for row in settings["chats"]
                ],
                "chats": [
                    {"chat_id": row["chat_id"], "scan_through_message_id": 0,
                     "read_pending_through_message_id": 0,
                     "read_acked_through_message_id": 0}
                    for row in settings["chats"]
                ],
            })
        triggered = self.trigger_run()
        return self._write_status(
            last_result="activation_requested", last_error_type=None,
            monitoring_phase="activation_requested", activation_required=False,
            monitoring_active=False, run_triggered=triggered,
        )

    async def revoke_and_reset(self) -> Dict[str, Any]:
        revoked = self.revoked
        revoked.set()
        possible_session = (
            self.paths.telegram_session_outstanding.exists()
            or self.paths.telegram_session.exists()
        )
        # Persist the operator action before the first await. Cancellation or
        # power loss while hung Telethon work is being cancelled must not let a
        # restart reuse the still-live session as if reset had never begun.
        self._write_revocation_warning()
        cleanup = asyncio.create_task(
            self._revoke_and_reset_inner(possible_session))
        cancelled = False
        while not cleanup.done():
            try:
                await asyncio.shield(cleanup)
            except asyncio.CancelledError:
                cancelled = True
        result = cleanup.result()
        if cancelled:
            raise asyncio.CancelledError
        return result

    async def _revoke_and_reset_inner(
        self, possible_session: bool,
    ) -> Dict[str, Any]:
        # Cancel first: setup methods intentionally hold state_lock across their
        # network operation, so waiting for the lock before cancellation would
        # make reset unavailable when Telegram hangs.
        await self._cancel_active_operations()
        logout_confirmed = not possible_session
        logout_cancelled = False
        async with self.state_lock:
            try:
                if self.paths.credentials.exists() and self.paths.telegram_session.exists():
                    # A failed or missing VPN makes remote logout unknowable. It
                    # must never fall back to Telegram over the host route.
                    await self._ensure_vpn()
                    credentials = load_credentials(self.paths)
                    logout_confirmed = bool(await asyncio.wait_for(
                        self._gateway(credentials).logout(self._session_text()), timeout=20))
            except asyncio.CancelledError:
                logout_confirmed = False
                logout_cancelled = True
            except Exception:
                logout_confirmed = False
            finally:
                try:
                    await self._stop_vpn()
                except asyncio.CancelledError:
                    logout_confirmed = False
                    logout_cancelled = True
                except Exception:
                    # Local credential deletion and the persistent remote-
                    # revocation warning must not depend on a clean child exit.
                    logout_confirmed = False
                finally:
                    # The normal logout only covers the canonical session. A
                    # crashed sign-in may have created a second Telegram device.
                    if self.paths.telegram_relogin_pending.exists():
                        logout_confirmed = False
                    unlink_atomic_material(self.paths.reset_files())
                    self.paths.remove_empty_vpn_dir()
                    if logout_confirmed:
                        unlink_atomic_material((
                            self.paths.telegram_session_outstanding,
                            self.paths.revocation_warning,
                        ))
                    else:
                        self._write_revocation_warning()
                    # Old runs retain the set Event object; new setup receives a new one.
                    self.revoked = asyncio.Event()
                    self._last_attempt = None
                    self._setup_deadline_mono = None
                    self._vpn_repair_state = "idle"
                    self._vpn_repair_attempted = 0
                    self._vpn_repair_error_type = None
                    # Счётчик и cooldown принадлежат прежней эпохе: пережив
                    # reset, они дали бы авторезолв поверх узла нового
                    # владельца — или, наоборот, запретили бы его на полчаса.
                    self._telegram_stall_ticks = 0
                    self._vpn_reresolve_after_mono = None
                    self._read_ack_done = None
                    self._read_ack_attempts = None
                    self._topics_confirmed.clear()
        result = self._write_status(
            phase="fresh", configured=False, chat_locked=False,
            consent_active=False, pending_digest_upload=False,
            pending_monitor_upload=False, source_id=None, chats=[],
            monitoring_phase="not_selected", activation_required=False,
            monitoring_active=False,
            upload_public_key=None, upload_key_fingerprint=None,
            model=None, upload_target=None, consent_expires_at=None,
            dialogs=[], phone_masked=None, last_result="reset",
            last_error_type=None if logout_confirmed else "TelegramLogoutUnconfirmed",
            revocation_required=not logout_confirmed,
            last_message_count=None, last_through_message_id=None,
            # Журнал принадлежит прежней конфигурации: после factory reset
            # следующий владелец не должен видеть историю предыдущей.
            recent_runs=[], failed_chat_count=None,
            read_ack_result=None, read_ack_error_type=None,
            last_digest_failure=None, last_subscription_failure=None,
        )
        return result

    async def acknowledge_manual_revocation(self) -> Dict[str, Any]:
        """Clear the fail-closed warning only after explicit UI confirmation."""
        async with self.state_lock:
            if not self.paths.revocation_warning.exists():
                raise RuntimeError("there is no manual revocation warning")
            # The operator asserted remote termination. Finish any config-only
            # restore or failed-reset cleanup as one fresh credential epoch.
            try:
                await self._stop_vpn()
            finally:
                unlink_atomic_material(self.paths.reset_files())
                self.paths.remove_empty_vpn_dir()
            unlink_atomic_material((
                self.paths.telegram_session_outstanding,
                self.paths.revocation_warning,
            ))
            self._setup_deadline_mono = None
            self._vpn_repair_state = "idle"
            self._vpn_repair_attempted = 0
            self._vpn_repair_error_type = None
            self._telegram_stall_ticks = 0
            self._vpn_reresolve_after_mono = None
            self._read_ack_done = None
            self._read_ack_attempts = None
            self._topics_confirmed.clear()
            return self._write_status(
                phase="fresh", configured=False, chat_locked=False,
                consent_active=False, pending_digest_upload=False,
                pending_monitor_upload=False, source_id=None, chats=[],
                monitoring_phase="not_selected", activation_required=False,
                monitoring_active=False,
                upload_public_key=None, upload_key_fingerprint=None,
                model=None, upload_target=None, consent_expires_at=None,
                dialogs=[], phone_masked=None,
                last_result="manual_revocation_acknowledged",
                last_error_type=None,
                revocation_required=False,
                read_ack_result=None, read_ack_error_type=None,
                last_digest_failure=None, last_subscription_failure=None,
            )

    def _chat_display_map(self, settings: Dict[str, Any]) -> Dict[int, Dict[str, Any]]:
        """Значки и типы чатов для выпуска; битый файл не роняет выпуск."""
        chat_ids = [row["chat_id"] for row in settings.get("chats", [])]
        stored: Dict[int, Dict[str, Any]] = {}
        if self.paths.chat_display.exists():
            try:
                stored = validate_chat_display(
                    read_json(self.paths.chat_display, max_bytes=16 * 1024), chat_ids)
            except Exception:
                stored = {}
        default = {"emoji": DEFAULT_CHAT_EMOJI, "kind": "discussion", "short_name": None}
        return {chat_id: dict(stored.get(chat_id, default)) for chat_id in chat_ids}

    def _digest_rich(self) -> bool:
        """Уровень B включён владельцем; битый файл — уровень A."""
        if not self.paths.digest_style.exists():
            return False
        try:
            value = read_json(self.paths.digest_style, max_bytes=1024)
            return value == {"schema": DIGEST_STYLE_SCHEMA, "rich": True}
        except Exception:
            return False

    async def set_digest_rich(self, data: Any) -> Dict[str, Any]:
        """Переключатель уровня B: только после выкатки рендера v3 на DO."""
        if not isinstance(data, bool):
            raise ValueError("digest style flag must be boolean")
        async with self.state_lock:
            settings = load_settings(self.paths)
            if not settings["chat_locked"]:
                raise RuntimeError("digest style needs locked chats")
            # Отдельный файл, а не ключ в chat-display.json: валидатор 0.2.23
            # отверг бы лишний ключ, и откат молча потерял бы значки (ревью 06.10).
            atomic_write_json(self.paths.digest_style,
                              {"schema": DIGEST_STYLE_SCHEMA, "rich": data}, 0o600)
            return self._write_status(last_result="digest_style_saved",
                                      last_error_type=None)

    def _digest_layout(self, settings: Dict[str, Any], digest_date: str) -> DigestLayout:
        display = self._chat_display_map(settings)
        return DigestLayout(
            rich=self._digest_rich(),
            **self._layout_chats(settings, display, digest_date))

    def _layout_chats(self, settings: Dict[str, Any], display: Dict[int, Dict[str, Any]],
                      digest_date: str) -> Dict[str, Any]:
        return dict(digest_date=date.fromisoformat(digest_date), chats=tuple(
            ChatMeta(row["title"], display[row["chat_id"]]["emoji"],
                     display[row["chat_id"]]["kind"],
                     display[row["chat_id"]]["short_name"])
            for row in settings["chats"]))

    async def set_chat_display(self, data: Any) -> Dict[str, Any]:
        """Значок, тип и короткое имя одного чата из формы UI."""
        if not isinstance(data, dict) or set(data) != {
                "chat_id", "emoji", "kind", "short_name"}:
            raise ValueError("chat display data is invalid")
        async with self.state_lock:
            settings = load_settings(self.paths)
            if not settings["chat_locked"]:
                raise RuntimeError("chat display needs locked chats")
            chat_ids = [row["chat_id"] for row in settings["chats"]]
            chat_id = data["chat_id"]
            if type(chat_id) is not int or chat_id not in chat_ids:
                raise ValueError("chat display chat_id is unknown")
            short = data["short_name"]
            if isinstance(short, str) and not short.strip():
                short = None
            row = validate_chat_display_row({
                "emoji": data["emoji"], "kind": data["kind"], "short_name": short})
            current = self._chat_display_map(settings)
            current[chat_id] = row
            atomic_write_json(self.paths.chat_display, {
                "schema": CHAT_DISPLAY_SCHEMA,
                "chats": {str(key): value for key, value in current.items()},
            }, 0o600)
            return self._write_status(last_result="chat_display_saved",
                                      last_error_type=None)

    async def renew_consent(self, expires_at: Any,
                            scope: str = CONSENT_SCOPE) -> Dict[str, Any]:
        # scope по умолчанию — V1: legacy-путь ipc.dispatch не меняет маршрут.
        if scope not in CONSENT_SCOPES:
            raise ValueError("consent scope is invalid")
        async with self.state_lock:
            self._capture_epoch()
            settings = load_settings(self.paths)
            if not settings["chat_locked"] or settings["phase"] != "chat_locked":
                raise RuntimeError("consent can only be renewed for locked chats")
            current = self.clock().astimezone(timezone.utc)
            expires = validate_consent_expiry(expires_at, current)
            settings["consent"] = {
                "scope": scope,
                "granted_at": current.isoformat(timespec="seconds").replace("+00:00", "Z"),
                "expires_at": expires.isoformat(timespec="seconds").replace("+00:00", "Z"),
            }
            atomic_write_json(self.paths.settings, settings)
            return self._write_status(last_result="consent_renewed", last_error_type=None)

    def _assert_active_locked(
        self, revoked: asyncio.Event, source_id: str, chat_ids: List[int],
        trusted_now: Optional[datetime] = None,
    ) -> None:
        self._require_no_revocation_warning()
        if revoked.is_set():
            raise asyncio.CancelledError
        settings = load_settings(self.paths)
        actual_ids = [row["chat_id"] for row in settings.get("chats", [])]
        if (not settings["chat_locked"] or settings["source_id"] != source_id
                or actual_ids != chat_ids):
            raise asyncio.CancelledError
        if not consent_active(settings, self.clock()):
            raise asyncio.CancelledError
        if trusted_now is not None:
            granted = parse_utc(settings["consent"]["granted_at"], "consent_granted_at")
            expires = parse_utc(settings["consent"]["expires_at"], "consent_expires_at")
            trusted = trusted_now.astimezone(timezone.utc)
            if (not granted <= trusted < expires
                    or expires > trusted + timedelta(days=MAX_CONSENT_DAYS)):
                raise asyncio.CancelledError

    async def _assert_active(
        self, revoked: asyncio.Event, source_id: str, chat_ids: List[int],
        trusted_now: Optional[datetime] = None,
    ) -> None:
        if revoked.is_set():
            raise asyncio.CancelledError
        async with self.state_lock:
            self._assert_active_locked(revoked, source_id, chat_ids, trusted_now)
        if revoked.is_set():
            raise asyncio.CancelledError

    def _generated_at(self, gate: Dict[str, Any], gate_received_mono: float) -> datetime:
        elapsed = self.monotonic() - gate_received_mono
        if elapsed < 0 or elapsed > 3600:
            raise RuntimeError("gate age is outside the generation bound")
        return parse_utc(gate["server_time"], "server_time") + timedelta(seconds=elapsed)

    @staticmethod
    def _cursor_map(rows: List[Dict[str, Any]]) -> Dict[int, int]:
        return {row["chat_id"]: row["through_message_id"] for row in rows}

    @staticmethod
    def _cursor_rows(cursors: Dict[int, int]) -> List[Dict[str, int]]:
        return [
            {"chat_id": chat_id, "through_message_id": cursors[chat_id]}
            for chat_id in sorted(cursors)
        ]

    def _load_watch_state(self, source_id: str, chat_ids: List[int]) -> Dict[str, Any]:
        value = read_json(self.paths.watch_state, max_bytes=64 * 1024)
        required = {
            "schema", "source_id", "phase", "monitor_sequence",
            "monitor_content_sha256", "monitor_cursors", "chats"}
        # Метка ожидающих активации чатов появляется только на время
        # расширения и снимается вместе с принятым extension baseline,
        # поэтому она необязательна — но набор полей остаётся замкнутым.
        if not required <= set(value) or set(value) - required - {
                "pending_extension_chat_ids"}:
            raise ValueError("watch state has unexpected fields")
        awaiting = value.get("pending_extension_chat_ids")
        if awaiting is not None:
            known = {row["chat_id"] for row in value["chats"]
                     if isinstance(row, dict)}
            if (not isinstance(awaiting, list)
                    or len(awaiting) != len(set(awaiting))
                    or any(type(row) is not int for row in awaiting)
                    or not set(awaiting) <= known):
                raise ValueError("watch pending extension is invalid")
        if (value["schema"] != WATCH_STATE_SCHEMA or value["source_id"] != source_id
                or value["phase"] not in (
                    "activation_requested", "baseline_read_pending", "active")):
            raise ValueError("watch state identity/phase is invalid")
        sequence = value["monitor_sequence"]
        previous = value["monitor_content_sha256"]
        if type(sequence) is not int or not 0 <= sequence <= 2**63 - 1:
            raise ValueError("watch monitor sequence is invalid")
        if ((sequence == 0 and previous is not None)
                or (sequence > 0 and (
                    not isinstance(previous, str)
                    or re.fullmatch(r"[0-9a-f]{64}", previous) is None))):
            raise ValueError("watch monitor hash is invalid")
        monitor_rows = value["monitor_cursors"]
        chat_rows = value["chats"]
        if not isinstance(monitor_rows, list) or not isinstance(chat_rows, list):
            raise ValueError("watch cursors are invalid")
        if [row.get("chat_id") for row in monitor_rows if isinstance(row, dict)] != chat_ids:
            raise ValueError("watch monitor chat set is invalid")
        if [row.get("chat_id") for row in chat_rows if isinstance(row, dict)] != chat_ids:
            raise ValueError("watch local chat set is invalid")
        monitor_cursors: Dict[int, int] = {}
        for row in monitor_rows:
            if set(row) != {"chat_id", "through_message_id"}:
                raise ValueError("watch monitor cursor is invalid")
            through = row["through_message_id"]
            if type(through) is not int or not 0 <= through <= 2**63 - 1:
                raise ValueError("watch monitor cursor is invalid")
            monitor_cursors[row["chat_id"]] = through
        for row in chat_rows:
            if set(row) != {
                    "chat_id", "scan_through_message_id",
                    "read_pending_through_message_id",
                    "read_acked_through_message_id"}:
                raise ValueError("watch local cursor is invalid")
            scan = row["scan_through_message_id"]
            pending = row["read_pending_through_message_id"]
            acked = row["read_acked_through_message_id"]
            if (any(type(item) is not int for item in (scan, pending, acked))
                    or not 0 <= acked <= pending == scan <= 2**63 - 1
                    or monitor_cursors[row["chat_id"]] > scan):
                raise ValueError("watch local cursor ordering is invalid")
        if value["phase"] == "activation_requested" and (
                sequence != 0 or any(row["through_message_id"] != 0 for row in monitor_rows)
                or any(row["scan_through_message_id"] != 0 for row in chat_rows)):
            raise ValueError("activation state must start at zero")
        return value

    @staticmethod
    def _continuation(digest_hash, floors, retry=None):
        # Checksum the local metadata together with its exact wire artifact.
        # Never infer permission to extend a window from model-generated text.
        data = {"floors": floors}
        if retry:
            data["retry"] = retry
        return {**data, "sha256": content_hash({"digest": digest_hash, **data})}

    @classmethod
    def _validate_continuation(cls, value, chat_ids):
        item = value["continuation"]
        if not isinstance(item, dict):
            raise ValueError("invalid digest continuation")
        floors = item.get("floors")
        retry = item.get("retry", {}) if "chat_ranges" in value else {}
        if (not isinstance(floors, dict) or not isinstance(retry, dict)
                or not (floors or retry) or floors.keys() & retry.keys()
                or not (floors.keys() | retry.keys()) <= {str(chat_id) for chat_id in chat_ids}
                or item != cls._continuation(value["content_sha256"], floors, retry)):
            raise ValueError("invalid digest continuation")
        for stamp in (floors | retry).values():
            floor = parse_utc(stamp, "digest continuation")
            if floor.isoformat() != stamp or floor.date() >= date.fromisoformat(value["digest_date"]):
                raise ValueError("invalid digest continuation boundary")

    def _read_pending(self, path: Any, stream: str) -> Optional[bytes]:
        return self._pending_with_continuation(path, stream)[0]

    def _pending_with_continuation(self, path, stream):
        if not path.exists():
            return None, None
        # Local-only metadata shares the atomic write with the pending issue.
        # The canonical upload itself is still subject to the original limit.
        limit = MAX_UPLOAD_BYTES + (2048 if stream == "digest" else 0)
        with path.open("rb") as file:
            raw = file.read(limit + 1)
        if len(raw) > limit:
            raise ValueError(f"pending {stream} upload exceeds hard limit")
        try:
            value = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise ValueError(f"pending {stream} upload is invalid") from None
        if not isinstance(value, dict):
            raise ValueError(f"pending {stream} upload is invalid")
        if stream == "digest" and "continuation" in value:
            if canonical_json_bytes(value) + b"\n" != raw:
                raise ValueError("pending digest upload bytes changed")
            upload = {k: v for k, v in value.items() if k != "continuation"}
            wire = canonical_digest_bytes(upload)
            self._validate_continuation(value, [r["chat_id"] for r in upload["chat_ranges"]])
            return wire, value["continuation"]
        canonical = (
            canonical_monitor_bytes(validate_monitor_upload(value))
            if stream == "monitor"
            else canonical_digest_bytes(validate_digest_upload(value))
        )
        if canonical != raw:
            raise ValueError(f"pending {stream} upload bytes changed")
        return raw, None

    def _apply_monitor_payload(
        self, state: Dict[str, Any], payload: Dict[str, Any],
    ) -> Dict[str, Any]:
        if state["monitor_sequence"] == payload["sequence"]:
            if state["monitor_content_sha256"] != payload["content_sha256"]:
                raise RuntimeError("monitor checkpoint hash mismatch")
            return state
        if (payload["sequence"] != state["monitor_sequence"] + 1
                or payload["previous_sha256"] != state["monitor_content_sha256"]):
            raise RuntimeError("monitor payload is not linked to local checkpoint")
        remote = self._cursor_map(state["monitor_cursors"])
        local = {row["chat_id"]: row for row in state["chats"]}
        for row in payload["ranges"]:
            chat_id = row["chat_id"]
            if remote.get(chat_id) != row["from_message_id_exclusive"]:
                raise RuntimeError("monitor payload skipped remote cursor")
            through = row["through_message_id"]
            if through < local[chat_id]["scan_through_message_id"]:
                raise RuntimeError("monitor payload moved local cursor backwards")
            remote[chat_id] = through
            local[chat_id]["scan_through_message_id"] = through
            local[chat_id]["read_pending_through_message_id"] = through
        if payload["kind"] == "baseline":
            if state["phase"] != "activation_requested":
                raise RuntimeError("baseline does not match local activation phase")
            state["phase"] = "baseline_read_pending"
        elif state["phase"] != "active":
            raise RuntimeError("mentions require active monitoring")
        state["monitor_sequence"] = payload["sequence"]
        state["monitor_content_sha256"] = payload["content_sha256"]
        state["monitor_cursors"] = self._cursor_rows(remote)
        state["chats"] = [local[chat_id] for chat_id in sorted(local)]
        if payload["kind"] == "extension_baseline":
            # Метка снимается ЗДЕСЬ, где payload применяется, а не в ветке
            # отправки: тот же payload доезжает и вторым путём — из
            # `monitor_pending` после обрыва между выгрузкой и записью
            # состояния. Снимая метку только на счастливом пути, мы делали
            # обычную аварию невосстановимой: следующий тик снова считал чат
            # ожидающим и падал на несовпадении курсора, навсегда.
            accepted = {row["chat_id"] for row in payload["ranges"]}
            remaining = [
                value for value in (state.get("pending_extension_chat_ids") or [])
                if value not in accepted
            ]
            if remaining:
                state["pending_extension_chat_ids"] = remaining
            else:
                state.pop("pending_extension_chat_ids", None)
        return state

    @staticmethod
    def _monitor_position(gate_section: Dict[str, Any]) -> tuple[Any, ...]:
        return (
            gate_section["next_sequence"], gate_section["previous_sha256"],
            tuple((row["chat_id"], row["through_message_id"])
                  for row in gate_section["cursors"]),
        )

    def _expected_monitor_position(self, state: Dict[str, Any]) -> tuple[Any, ...]:
        return (
            state["monitor_sequence"] + 1,
            state["monitor_content_sha256"],
            tuple((row["chat_id"], row["through_message_id"])
                  for row in state["monitor_cursors"]),
        )

    def _position_after_monitor_payload(
        self, state: Dict[str, Any], payload: Dict[str, Any],
    ) -> tuple[Any, ...]:
        cursors = self._cursor_map(state["monitor_cursors"])
        for row in payload["ranges"]:
            cursors[row["chat_id"]] = row["through_message_id"]
        return (
            payload["sequence"] + 1, payload["content_sha256"],
            tuple(sorted(cursors.items())),
        )

    async def _handle_monitor_pending(
        self, raw: bytes, gate: Dict[str, Any], transport: Any,
        revoked: asyncio.Event, source_id: str, chat_ids: List[int],
        gate_received_mono: float,
    ) -> Dict[str, Any]:
        payload = json.loads(raw.decode("utf-8"))
        state = self._load_watch_state(source_id, chat_ids)
        remote = self._monitor_position(gate["monitor"])
        local = self._expected_monitor_position(state)
        accepted = remote == self._position_after_monitor_payload(state, payload)
        if not accepted and remote != local:
            raise ReceiverChainError(
                "pending monitor upload does not match remote chain")
        if not accepted and payload["kind"] == "mentions":
            # Событие упоминания мог застейджить 0.2.12 и не успеть выгрузить.
            # С 13.09.2026 упоминания не доставляются вовсе, поэтому
            # недоставленное не досылается, а выбрасывается. Цепочку это не
            # рвёт: приёмник стоит ровно на локальном чекпойнте (проверено
            # выше), а локальные курсоры до принятия не двигались — откат на
            # 0.2.12 просто пересканирует тот же диапазон. Принятое же
            # приёмником событие (потерянная квитанция) по-прежнему только
            # применяется локально — ниже, без повторной выгрузки.
            async with self.state_lock:
                self._assert_active_locked(
                    revoked, source_id, chat_ids,
                    self._generated_at(gate, gate_received_mono),
                )
                safe_unlink(self.paths.monitor_pending)
            return self._load_watch_state(source_id, chat_ids)
        if not accepted:
            if len(raw) > gate["monitor"]["max_upload_bytes"]:
                raise RuntimeError("pending monitor upload exceeds receiver limit")
            await self._assert_active(
                revoked, source_id, chat_ids,
                self._generated_at(gate, gate_received_mono),
            )
            await transport.upload_monitor(raw, revoked)
        async with self.state_lock:
            self._assert_active_locked(
                revoked, source_id, chat_ids,
                self._generated_at(gate, gate_received_mono),
            )
            state = self._load_watch_state(source_id, chat_ids)
            state = self._apply_monitor_payload(state, payload)
            atomic_write_json(self.paths.watch_state, state)
            safe_unlink(self.paths.monitor_pending)
        return state

    async def _retry_read_acks(
        self, state: Dict[str, Any], gateway: Any, session: str,
        chats: List[Dict[str, Any]], revoked: asyncio.Event, source_id: str,
        chat_ids: List[int], gate: Dict[str, Any], gate_received_mono: float,
        *, limits: Optional[Dict[int, int]] = None,
        check_topics: Optional[Dict[int, int]] = None,
    ) -> tuple[Dict[str, Any], List[int]]:
        by_id = {row["chat_id"]: row for row in chats}
        targets: List[tuple[int, PeerSpec, int]] = []
        topics_only: set[int] = set()
        expected: Dict[int, tuple[int, int]] = {}
        for cursor in state["chats"]:
            chat_id = cursor["chat_id"]
            pending = cursor["read_pending_through_message_id"]
            # Не потерять хвост утренней пометки за границей ручного выпуска.
            through = pending if limits is None else min(pending, limits.get(chat_id, 0))
            peer = PeerSpec.from_dict(by_id[chat_id]["peer"])
            if through <= cursor["read_acked_through_message_id"]:
                # Вне обычного прохода (активация) не поднимать старые темы.
                # Ручная пометка ограничена квитанцией, утренняя — свежим top.
                through = min(through, (check_topics or {}).get(chat_id, 0))
                if peer.kind != "channel" or through <= self._topics_confirmed.get(chat_id, 0):
                    continue
                topics_only.add(chat_id)
            targets.append((chat_id, peer, through))
            expected[chat_id] = (pending, through)
        if targets:
            await self._assert_active(
                revoked, source_id, chat_ids,
                self._generated_at(gate, gate_received_mono),
            )
            succeeded, failed, incomplete = await self._bounded_external(
                gateway.acknowledge_reads(session, targets, topics_only=topics_only),
                TELEGRAM_FETCH_TIMEOUT_S,
            )
            expected_ids = set(expected)
            if (not isinstance(succeeded, list) or not isinstance(failed, list)
                    or not isinstance(incomplete, list)
                    or len(succeeded) != len(set(succeeded))
                    or len(failed) != len(set(failed))
                    or len(incomplete) != len(set(incomplete))
                    or not set(incomplete) <= set(succeeded)
                    or set(succeeded).intersection(failed)
                    or set(succeeded).union(failed) != expected_ids):
                raise RuntimeError("Telegram read acknowledgement result is invalid")
            async with self.state_lock:
                self._assert_active_locked(
                    revoked, source_id, chat_ids,
                    self._generated_at(gate, gate_received_mono),
                )
                latest = self._load_watch_state(source_id, chat_ids)
                for chat_id in succeeded:
                    latest_row = next(
                        row for row in latest["chats"] if row["chat_id"] == chat_id)
                    pending, through = expected[chat_id]
                    if latest_row["read_pending_through_message_id"] != pending:
                        raise RuntimeError("read acknowledgement target changed")
                    latest_row["read_acked_through_message_id"] = max(
                        latest_row["read_acked_through_message_id"], through)
                if set(succeeded) - topics_only:
                    atomic_write_json(self.paths.watch_state, latest)
                for chat_id in set(succeeded) - set(incomplete):
                    self._topics_confirmed[chat_id] = max(
                        self._topics_confirmed.get(chat_id, 0), expected[chat_id][1])
                state = latest
            failed = failed + incomplete
        else:
            failed = []
        if (state["phase"] == "baseline_read_pending"
                and all(row["read_acked_through_message_id"]
                        == row["read_pending_through_message_id"]
                        for row in state["chats"])):
            async with self.state_lock:
                latest = self._load_watch_state(source_id, chat_ids)
                latest["phase"] = "active"
                atomic_write_json(self.paths.watch_state, latest)
                state = latest
        return state, failed

    async def _fresh_gate(
        self, transport: Any, source_id: str, chat_ids: List[int],
        revoked: asyncio.Event, *, manual: bool = False,
    ) -> tuple[Dict[str, Any], float]:
        request = transport.manual_gate if manual else transport.gate
        gate = await request(source_id, chat_ids, revoked)
        validate_gate(gate, chat_ids)
        digest = gate["digest"]
        if manual != (digest["reason"] == "manual"):
            raise ReceiverChainError("receiver gate mode mismatch")
        if manual:
            now = parse_utc(gate["server_time"], "server_time")
            local = now.astimezone(MOSCOW)
            end = parse_utc(digest["accept_until"], "accept_until")
            midnight = (local + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
            if (not digest["due"] or gate["timezone"] != "Europe/Moscow"
                    or digest["digest_date"] != local.date().isoformat()
                    or not self._in_digest_window(gate)
                    or not now < end <= min(now + timedelta(hours=1), midnight)):
                raise ReceiverChainError("invalid manual issue window")
        received = self.monotonic()
        await self._assert_active(
            revoked, source_id, chat_ids, self._generated_at(gate, received))
        return gate, received

    def _verify_monitor_chain(
        self, state: Dict[str, Any], gate: Dict[str, Any],
        pending_raw: Optional[bytes],
    ) -> None:
        """Сверить позицию цепочки monitor у приёмника с локальной.

        Проверка локальная и дешёвая, поэтому идёт на КАЖДОМ тике, до VPN и
        до решения, нужен ли Telegram вообще: откат или прыжок цепочки
        приёмника виден в статусе сразу, а не только в утреннем окне."""
        allowed = {self._expected_monitor_position(state)}
        if pending_raw is not None:
            pending = json.loads(pending_raw.decode("utf-8"))
            allowed.add(self._position_after_monitor_payload(state, pending))
        # Приёмник мог объявить расширение: у него появился курсор чата,
        # которого локально ещё нет. Это не откат и не прыжок цепочки —
        # sequence и хеш при этом те же, отличается только состав курсоров.
        # Сверять состав вслепую значило бы ронять КАЖДЫЙ тик в окне между
        # `extend_chat_set.sh` и принятием чата, унося с собой и дайджест.
        known_ids = {row["chat_id"] for row in state["monitor_cursors"]}
        announced = self._monitor_position(gate["monitor"])
        settled = (
            announced[0], announced[1],
            tuple(row for row in announced[2] if row[0] in known_ids),
        )
        if announced not in allowed and settled not in allowed:
            raise ReceiverChainError(
                "receiver monitor chain rolled back or jumped")

    def _monitor_service_needed(
        self, state: Dict[str, Any], gate: Dict[str, Any],
    ) -> bool:
        """Нужна ли служебная работа цепочки monitor в этом тике.

        Это редкие состояния после ручной активации или расширения набора, и
        они идут сразу, вне утреннего окна: иначе активация ждала бы утра, а
        приёмник — baseline."""
        return (
            self.paths.monitor_pending.exists()
            or state["phase"] != "active"
            or bool(state.get("pending_extension_chat_ids"))
            or gate["monitor"]["baseline_required"]
        )

    @staticmethod
    def _in_digest_window(gate: Dict[str, Any]) -> bool:
        """Время приёмника внутри окна выпуска, границы включительно.

        Сравнение идёт по authenticated `server_time`, а не по часам Umbrel:
        уехавшие часы устройства не должны ни открывать, ни закрывать окно.
        Само окно (08:00–09:45 по Europe/Moscow) задаёт приёмник."""
        server_time = parse_utc(gate["server_time"], "server_time")
        return (
            parse_utc(gate["digest"]["prepare_not_before"], "prepare_not_before")
            <= server_time
            <= parse_utc(gate["digest"]["accept_until"], "accept_until")
        )

    @staticmethod
    def _read_ack_key(
        gate: Dict[str, Any], source_id: str, chat_ids: List[int],
    ) -> tuple:
        return source_id, tuple(chat_ids), gate["digest"]["digest_date"]

    def _morning_pass_needed(
        self, gate: Dict[str, Any], source_id: str, chat_ids: List[int],
    ) -> bool:
        """Нужен ли Telegram утром: только в окне и только если есть работа."""
        if not self._in_digest_window(gate):
            return False
        return (
            gate["digest"]["due"]
            or self.paths.pending.exists()
            or self._read_ack_done != self._read_ack_key(gate, source_id, chat_ids)
        )

    async def _run_monitor(
        self, gate: Dict[str, Any], gate_received_mono: float, transport: Any,
        gateway: Any, settings: Dict[str, Any], session: str,
        revoked: asyncio.Event,
    ) -> tuple[Dict[str, Any], float, int]:
        """Служебная работа цепочки monitor.

        С 13.09.2026 активный монитор ничего не сканирует и событий mentions
        не формирует: поминутный проход по Telegram держал аккаунт Ивана
        «в сети» круглые сутки. Здесь осталось только то, что нужно самой
        цепочке: досылка pending-артефакта, baseline активации с пометкой
        старого непрочитанного и extension baseline нового чата.

        Цепочку приёмника вызывающий уже сверил до VPN
        (`_verify_monitor_chain`)."""
        source_id = settings["source_id"]
        chats = settings["chats"]
        chat_ids = [row["chat_id"] for row in chats]
        state = self._load_watch_state(source_id, chat_ids)
        pending_raw = self._read_pending(self.paths.monitor_pending, "monitor")
        if pending_raw is not None:
            state = await self._handle_monitor_pending(
                pending_raw, gate, transport, revoked, source_id, chat_ids,
                gate_received_mono,
            )
            # A remote mutation makes the old monitor gate stale.
            gate, gate_received_mono = await self._fresh_gate(
                transport, source_id, chat_ids, revoked)

        # Baseline completion is its own durable phase. A retry tick performs
        # only the outstanding read batch; the morning pass may follow in the
        # same tick once the phase has become active.
        if state["phase"] == "baseline_read_pending":
            state, failed_chat_ids = await self._retry_read_acks(
                state, gateway, session, chats, revoked, source_id, chat_ids,
                gate, gate_received_mono,
            )
            return gate, gate_received_mono, len(failed_chat_ids)

        if state["phase"] == "activation_requested":
            if not gate["monitor"]["baseline_required"]:
                raise RuntimeError("receiver refused required baseline")
            selected = [
                (row["chat_id"], PeerSpec.from_dict(row["peer"])) for row in chats
            ]
            await self._assert_active(
                revoked, source_id, chat_ids,
                self._generated_at(gate, gate_received_mono),
            )
            tops = await self._bounded_external(
                gateway.snapshot_tops(session, selected), TELEGRAM_FETCH_TIMEOUT_S)
            ranges = [
                {"chat_id": row["chat_id"],
                 "from_message_id_exclusive": gate["monitor"]["cursors"][index][
                     "through_message_id"],
                 "through_message_id": tops[row["chat_id"]]}
                for index, row in enumerate(chats)
            ]
            payload = build_monitor_upload(
                source_id=source_id, gate=gate, kind="baseline", ranges=ranges,
                events=[], generated_at=self._generated_at(gate, gate_received_mono),
            )
            pending = canonical_monitor_bytes(payload)
            if len(pending) > gate["monitor"]["max_upload_bytes"]:
                raise RuntimeError("baseline exceeds receiver max_upload_bytes")
            async with self.state_lock:
                self._assert_active_locked(
                    revoked, source_id, chat_ids,
                    self._generated_at(gate, gate_received_mono),
                )
                atomic_write_bytes(self.paths.monitor_pending, pending, 0o600)
            await transport.upload_monitor(pending, revoked)
            async with self.state_lock:
                self._assert_active_locked(
                    revoked, source_id, chat_ids,
                    self._generated_at(gate, gate_received_mono),
                )
                state = self._load_watch_state(source_id, chat_ids)
                state = self._apply_monitor_payload(state, payload)
                atomic_write_json(self.paths.watch_state, state)
                safe_unlink(self.paths.monitor_pending)
            state, read_failures = await self._retry_read_acks(
                state, gateway, session, chats, revoked, source_id, chat_ids,
                gate, gate_received_mono,
            )
            # Do not act beyond the frozen baseline without a fresh status.
            fresh_gate, fresh_mono = await self._fresh_gate(
                transport, source_id, chat_ids, revoked)
            return fresh_gate, fresh_mono, len(set(read_failures))

        if state["phase"] != "active" or gate["monitor"]["baseline_required"]:
            raise ReceiverChainError("local and remote baseline state disagree")

        # Новизна чата ХРАНИТСЯ явно, а не выводится из нулевых курсоров:
        # у чата, где на момент baseline не было ни одного сообщения, курсор
        # тоже ноль — и он бесконечно получал бы чужой extension_baseline,
        # хотя к расширению отношения не имеет.
        awaiting = set(state.get("pending_extension_chat_ids") or [])
        fresh_chats = [row for row in chats if row["chat_id"] in awaiting]
        if fresh_chats:
            # Чат принят расширением и ещё не активирован: приёмник ждёт от нас
            # extension baseline. Он продолжает цепочку monitor, поэтому
            # курсоры остальных чатов не двигаются, а история не начинается
            # заново — ради этого расширение и делалось.
            await self._assert_active(
                revoked, source_id, chat_ids,
                self._generated_at(gate, gate_received_mono),
            )
            tops = await self._bounded_external(
                gateway.snapshot_tops(session, [
                    (row["chat_id"], PeerSpec.from_dict(row["peer"]))
                    for row in fresh_chats
                ]),
                TELEGRAM_FETCH_TIMEOUT_S,
            )
            payload = build_monitor_upload(
                source_id=source_id, gate=gate, kind="extension_baseline",
                ranges=[
                    {"chat_id": row["chat_id"], "from_message_id_exclusive": 0,
                     "through_message_id": tops[row["chat_id"]]}
                    for row in fresh_chats
                ],
                events=[],
                generated_at=self._generated_at(gate, gate_received_mono),
            )
            pending = canonical_monitor_bytes(payload)
            if len(pending) > gate["monitor"]["max_upload_bytes"]:
                raise RuntimeError(
                    "extension baseline exceeds receiver max_upload_bytes")
            async with self.state_lock:
                self._assert_active_locked(
                    revoked, source_id, chat_ids,
                    self._generated_at(gate, gate_received_mono),
                )
                atomic_write_bytes(self.paths.monitor_pending, pending, 0o600)
            await transport.upload_monitor(pending, revoked)
            async with self.state_lock:
                self._assert_active_locked(
                    revoked, source_id, chat_ids,
                    self._generated_at(gate, gate_received_mono),
                )
                state = self._load_watch_state(source_id, chat_ids)
                state = self._apply_monitor_payload(state, payload)
                atomic_write_json(self.paths.watch_state, state)
                safe_unlink(self.paths.monitor_pending)
            # Дальше в этом же тике можно идти только от свежего authenticated
            # gate: набор изменился.
            fresh_gate, fresh_mono = await self._fresh_gate(
                transport, source_id, chat_ids, revoked)
            return fresh_gate, fresh_mono, 0

        return gate, gate_received_mono, 0

    async def _run_morning_read_ack(
        self, gate: Dict[str, Any], gate_received_mono: float, gateway: Any,
        settings: Dict[str, Any], session: str, revoked: asyncio.Event,
        *, limits: Optional[Dict[int, int]] = None,
    ) -> List[int]:
        """Утренняя пометка прочитанным до последнего сообщения каждого чата.

        Решение 13.09.2026: раз в сутки, в утреннем окне и после выпуска.
        Вершина чата берётся точным GetPeerDialogs без листинга диалогов и
        без чтения текста; курсор под state_lock только растёт
        (`max(текущий, top)`), назад не двигается. Дальше работает общий
        `_retry_read_acks`: подтверждённую группу не помечаем повторно,
        но проверяем её темы, если их результат ещё неизвестен.

        Чат, принятый расширением и ещё ждущий extension baseline, не
        трогается: его курсор обязан начаться с baseline, а пометка раньше
        него сдвинула бы локальный курсор за будущий диапазон baseline. Такой
        чат считается неподтверждённым, и день не закрывается, пока не
        исчерпан MORNING_READ_ACK_MAX_ATTEMPTS.

        Возвращает неподтверждённые чаты: чью вершину не получили и чью
        пометку Telegram не принял. Пустой список — пометка за день сделана."""
        source_id = settings["source_id"]
        chats = settings["chats"]
        chat_ids = [row["chat_id"] for row in chats]
        state = self._load_watch_state(source_id, chat_ids)
        if state["phase"] != "active":
            raise RuntimeError("morning read acknowledgement requires active monitoring")
        awaiting = set(state.get("pending_extension_chat_ids") or [])
        selected = [
            (row["chat_id"], PeerSpec.from_dict(row["peer"]))
            for row in chats if row["chat_id"] not in awaiting
            and (limits is None or row["chat_id"] in limits)
        ]
        tops: Any = {}
        top_failures: Any = []
        if limits is not None:
            # Ручная пометка — только до принятых границ, без свежего
            # запроса вершин, который захватил бы следующие сообщения.
            tops = limits
        elif selected:
            await self._assert_active(
                revoked, source_id, chat_ids,
                self._generated_at(gate, gate_received_mono),
            )
            tops, top_failures = await self._bounded_external(
                gateway.snapshot_peer_tops(session, selected),
                TELEGRAM_FETCH_TIMEOUT_S,
            )
            await self._assert_active(
                revoked, source_id, chat_ids,
                self._generated_at(gate, gate_received_mono),
            )
        if (not isinstance(tops, dict) or not isinstance(top_failures, list)
                or len(top_failures) != len(set(top_failures))
                or set(tops).intersection(top_failures)
                or set(tops).union(top_failures) != {row[0] for row in selected}
                or any(type(top) is not int or top < 0 for top in tops.values())):
            raise RuntimeError("Telegram top snapshot result is invalid")
        async with self.state_lock:
            self._assert_active_locked(
                revoked, source_id, chat_ids,
                self._generated_at(gate, gate_received_mono),
            )
            state = self._load_watch_state(source_id, chat_ids)
            moved = False
            for row in state["chats"]:
                top = tops.get(row["chat_id"])
                if top is None or top <= row["scan_through_message_id"]:
                    continue
                row["scan_through_message_id"] = top
                row["read_pending_through_message_id"] = top
                moved = True
            if moved:
                atomic_write_json(self.paths.watch_state, state)
        state, read_failures = await self._retry_read_acks(
            state, gateway, session, chats, revoked, source_id, chat_ids,
            gate, gate_received_mono, limits=limits, check_topics=tops,
        )
        unconfirmed = set(top_failures) | set(read_failures) | awaiting
        if limits is not None:
            unconfirmed.update(row["chat_id"] for row in state["chats"]
                               if row["read_acked_through_message_id"] < limits.get(row["chat_id"], 0))
        return [chat_id for chat_id in chat_ids if chat_id in unconfirmed]

    async def _run_morning_pass(
        self, gate: Dict[str, Any], gate_received_mono: float, transport: Any,
        gateway: Any, settings: Dict[str, Any], credentials: Dict[str, Any],
        session: str, revoked: asyncio.Event, *, manual_read: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Утренний проход: сначала выпуск, затем пометка прочитанным.

        Потоки независимы, как и раньше: обычный отказ выпуска не отменяет
        пометку, а отказ пометки — выпуск. Порядок выбран намеренно: пометка
        не должна ни задерживать выпуск, ни съедать его окно. Отмена и отзыв
        (CancelledError, в том числе из `_assert_active`) и разрыв цепочки
        приёмника (`ReceiverChainError`) по-прежнему роняют весь тик.

        Возвращает изменения статуса. Признак stall здесь не выводится:
        отказ выпуска бывает и при живом Telegram (OpenRouter, туннель,
        выгрузка), поэтому тик судит `_TelegramContact`."""
        source_id = settings["source_id"]
        chat_ids = [row["chat_id"] for row in settings["chats"]]
        changes: Dict[str, Any] = {}
        digest_error: Optional[str] = None
        manual_limits = {} if manual_read else None
        subscription_attempts = getattr(
            self.digest_function, "subscription_attempts", None)
        try:
            result, message_count = await self._run_digest(
                gate, gate_received_mono, transport, gateway, settings,
                credentials, session, revoked, manual_limits=manual_limits,
            )
        except ReceiverChainError:
            raise
        except Exception as exc:
            digest_error = type(exc).__name__
            changes["last_result"] = "error"
            # Тип исключения один на все отказы OpenRouter: 02.10.2026 за ним
            # не было видно, что модель отвечала, а выпуск отбраковывался.
            # Последний отказ выпуска переживает пустые тики остатка суток.
            failure = exc.failure if isinstance(exc, OpenRouterError) else None
            changes["last_error_detail"] = failure_label(failure)
            changes["last_digest_failure"] = {
                "at": self.clock().isoformat(),
                "error_type": digest_error,
                **(failure or {}),
            }
        else:
            changes["last_result"] = result
            changes["last_message_count"] = message_count
        if getattr(self.digest_function, "subscription_attempts",
                   None) != subscription_attempts:
            # Звено подписки пробовалось в этом проходе: его итог (отказ или
            # None после успеха) переживает пустые тики, как отказ выпуска.
            changes["last_subscription_failure"] = (
                self.digest_function.last_subscription_failure)

        ack_error: Optional[str] = None
        ack_failed = 0
        ack_key = self._read_ack_key(gate, source_id, chat_ids)
        if manual_read is not None:
            if manual_limits and not digest_error:
                try:
                    failed = await self._run_morning_read_ack(
                        gate, gate_received_mono, gateway, settings, session, revoked,
                        limits=manual_limits)
                except Exception as exc:
                    ack_error = type(exc).__name__
                    changes.update(read_ack_result="error", read_ack_error_type=ack_error)
                    ack_failed = len(manual_limits)
                else:
                    ack_failed = len(failed)
                    changes.update(read_ack_result="read_ack_partial" if failed else "read_acked",
                                   read_ack_error_type=None)
        elif self._read_ack_done != ack_key:
            previous = self._read_ack_attempts
            attempt, ticks = (
                previous[1:] if previous is not None and previous[0] == ack_key
                else (0, 0))
            try:
                unconfirmed = await self._run_morning_read_ack(
                    gate, gate_received_mono, gateway, settings, session, revoked,
                )
            except Exception as exc:
                ack_error = type(exc).__name__
                ack_failed = len(chat_ids)
                changes.update(read_ack_result="error",
                               read_ack_error_type=ack_error)
            else:
                ack_failed = len(unconfirmed)
                changes.update(
                    read_ack_result=(
                        "read_ack_partial" if unconfirmed else "read_acked"),
                    read_ack_error_type=None,
                )
            # Полностью подтверждённый день закрывается сразу, частичный или
            # упавший повторится следующим тиком в окне — но не больше
            # MORNING_READ_ACK_MAX_ATTEMPTS раз. Исчерпанный день закрывается
            # с исходом последней попытки: до следующего digest_date Telegram
            # ради пометки не трогается (выпуск в окне по-прежнему может).
            # Попытку тратит только тик, где Telegram хоть что-то ответил.
            # Ротация узла в 01:00 UTC бывает каждую ночь, и зависший маршрут
            # иначе съедал бы все три попытки до перерезолва: пометка за день
            # закрывалась, так и не дойдя до Telegram (ревью доков 13.09.2026).
            # Тик мёртвого маршрута «в сети» не держит — ему свой, более
            # высокий потолок MORNING_READ_ACK_MAX_TICKS. `gateway` здесь
            # всегда `_TelegramContact` тика: сырой gateway упадёт на
            # AttributeError, а не вернёт молча прежний расход попыток.
            ticks += 1
            if gateway.answered:
                attempt += 1
            self._read_ack_attempts = (ack_key, attempt, ticks)
            if ((ack_error is None and not ack_failed)
                    or attempt >= MORNING_READ_ACK_MAX_ATTEMPTS
                    or ticks >= MORNING_READ_ACK_MAX_TICKS):
                self._read_ack_done = ack_key

        # Тип ошибки выпуска важнее; отказ пометки при удачном выпуске тоже
        # должен остаться в журнале прогонов, а не только в read_ack_*.
        changes["last_error_type"] = digest_error or ack_error
        changes["failed_chat_count"] = ack_failed
        return changes

    def _load_digest_ack(
        self, source_id: str, chat_ids: List[int],
    ) -> Optional[Dict[str, Any]]:
        if not self.paths.acknowledged.exists():
            return None
        value = read_json(self.paths.acknowledged, max_bytes=32 * 1024)
        fields = {
                "schema", "source_id", "sequence", "content_sha256",
                "digest_date", "cursors"}
        if value.get("before_morning") is True:
            fields.add("before_morning")
        if "continuation" in value:
            fields.add("continuation")
        if set(value) != fields:
            raise ValueError("digest checkpoint has unexpected fields")
        if (value["schema"] != DIGEST_ACKNOWLEDGED_SCHEMA
                or value["source_id"] != source_id
                or type(value["sequence"]) is not int or value["sequence"] < 1
                or not isinstance(value["content_sha256"], str)
                or re.fullmatch(r"[0-9a-f]{64}", value["content_sha256"]) is None):
            raise ValueError("digest checkpoint is invalid")
        try:
            if date.fromisoformat(value["digest_date"]).isoformat() != value["digest_date"]:
                raise ValueError
        except (TypeError, ValueError):
            raise ValueError("digest checkpoint date is invalid") from None
        rows = value["cursors"]
        if (not isinstance(rows, list)
                or [row.get("chat_id") for row in rows if isinstance(row, dict)] != chat_ids):
            raise ValueError("digest checkpoint chat set is invalid")
        for row in rows:
            if (set(row) != {"chat_id", "through_message_id"}
                    or type(row["through_message_id"]) is not int
                    or row["through_message_id"] < 0):
                raise ValueError("digest checkpoint cursor is invalid")
        if "continuation" in value:
            self._validate_continuation(value, chat_ids)
        return value

    def _save_digest_ack(self, payload: Dict[str, Any], manual_limits=None, *,
                         continuation=None) -> Dict[str, Any]:
        validate_digest_upload(payload)
        before = (payload.get("manual") and
                  parse_utc(payload["cutoff_at"], "cutoff_at").astimezone(MOSCOW).hour < 8)
        checkpoint = {
            "schema": DIGEST_ACKNOWLEDGED_SCHEMA,
            **({"before_morning": True} if before else {}),
            "source_id": payload["source_id"],
            "sequence": payload["sequence"],
            "content_sha256": payload["content_sha256"],
            "digest_date": payload["digest_date"],
            "cursors": [
                {"chat_id": row["chat_id"],
                 "through_message_id": row["through_message_id"]}
                for row in payload["chat_ranges"]
            ],
        }
        if continuation and continuation["floors"]:
            checkpoint["continuation"] = self._continuation(
                payload["content_sha256"], continuation["floors"])
        atomic_write_json(self.paths.acknowledged, checkpoint)
        if manual_limits is not None and payload.get("manual"):
            manual_limits.update({row["chat_id"]: row["through_message_id"]
                                  for row in payload["chat_ranges"] if row["message_count"]})
        return checkpoint

    @staticmethod
    def _digest_position(section: Dict[str, Any]) -> tuple[Any, ...]:
        return (
            section["next_sequence"], section["previous_sha256"],
            tuple((row["chat_id"], row["through_message_id"])
                  for row in section["cursors"]),
        )

    def _digest_base(
        self, acknowledged: Optional[Dict[str, Any]], chat_ids: List[int],
    ) -> tuple[Any, ...]:
        if acknowledged is None:
            return 1, None, tuple((chat_id, 0) for chat_id in chat_ids)
        return (
            acknowledged["sequence"] + 1, acknowledged["content_sha256"],
            tuple((row["chat_id"], row["through_message_id"])
                  for row in acknowledged["cursors"]),
        )

    @staticmethod
    def _digest_after(payload: Dict[str, Any]) -> tuple[Any, ...]:
        return (
            payload["sequence"] + 1, payload["content_sha256"],
            tuple((row["chat_id"], row["through_message_id"])
                  for row in payload["chat_ranges"]),
        )

    @staticmethod
    def _digest_lookback(
        gate: Dict[str, Any], acknowledged: Optional[Dict[str, Any]],
    ) -> timedelta:
        """Насколько глубоко назад смотрит выпуск.

        Обычно — ровно ретроспектива дайджеста. Но приложение может
        простоять несколько суток (13–16.08.2026 так и было: протухший
        адрес узла), и тогда окно растягивается на пропущенные дни:
        суточный выпуск обязан покрыть всё, что накопилось с прошлого,
        иначе тишина в Telegram превратилась бы в потерю переписки.
        """
        lookback = timedelta(hours=DEFAULT_LOOKBACK_HOURS)
        if acknowledged is None:
            return lookback
        missed = (date.fromisoformat(gate["digest"]["digest_date"])
                  - date.fromisoformat(acknowledged["digest_date"])).days - 1
        return lookback + timedelta(days=max(0, missed))

    def _verify_digest_chain(self, gate, chat_ids, acknowledged, pending_value) -> bool:
        """Check the receiver position without advancing or deleting a checkpoint."""
        base = self._digest_base(acknowledged, chat_ids)
        allowed = {base}
        stale_local_pending = False
        if pending_value is not None:
            pending_base = (
                pending_value["sequence"], pending_value["previous_sha256"],
                tuple((row["chat_id"], row["from_message_id_exclusive"])
                      for row in pending_value["chat_ranges"]),
            )
            if pending_base == base:
                allowed.add(self._digest_after(pending_value))
            elif (acknowledged is not None
                  and pending_value["sequence"] == acknowledged["sequence"]
                  and pending_value["content_sha256"] == acknowledged["content_sha256"]
                  and pending_value["digest_date"] == acknowledged["digest_date"]
                  and self._digest_after(pending_value) == base):
                # The acknowledged checkpoint was fsynced before unlinking the
                # pending file. A power loss in that tiny window leaves both.
                stale_local_pending = True
            else:
                raise ReceiverChainError(
                    "pending digest is not linked to local checkpoint")
        remote = self._digest_position(gate["digest"])
        # Та же поправка, что и у монитора: в переходном окне у приёмника уже
        # есть курсор чата, которого локально ещё нет. Состав курсоров при
        # этом отличается, а sequence и хеш — нет; ронять из-за расширения
        # ДАЙДЖЕСТ, который к нему отношения не имеет, нельзя.
        settled_remote = (
            remote[0], remote[1],
            tuple(row for row in remote[2] if row[0] in set(chat_ids)),
        )
        if remote not in allowed and settled_remote not in allowed:
            raise ReceiverChainError("receiver digest chain rolled back or jumped")
        return stale_local_pending

    async def _run_digest(
        self, gate: Dict[str, Any], gate_received_mono: float, transport: Any,
        gateway: Any, settings: Dict[str, Any], credentials: Dict[str, Any],
        session: str, revoked: asyncio.Event, *, manual_limits=None,
    ) -> tuple[str, int]:
        manual = gate["digest"]["reason"] == "manual"
        source_id = settings["source_id"]
        chats = settings["chats"]
        chat_ids = [row["chat_id"] for row in chats]
        acknowledged = self._load_digest_ack(source_id, chat_ids)
        pending_raw, continuation = self._pending_with_continuation(self.paths.pending, "digest")
        pending_value = json.loads(pending_raw.decode("utf-8")) if pending_raw else None
        retry_floors = {}
        stale_local_pending = self._verify_digest_chain(gate, chat_ids, acknowledged, pending_value)
        remote = self._digest_position(gate["digest"])
        if stale_local_pending:
            async with self.state_lock:
                self._assert_active_locked(
                    revoked, source_id, chat_ids,
                    self._generated_at(gate, gate_received_mono),
                )
                safe_unlink(self.paths.pending)
            pending_raw = None
            pending_value = None
        if pending_value is not None:
            if remote == self._digest_after(pending_value):
                async with self.state_lock:
                    self._assert_active_locked(
                        revoked, source_id, chat_ids,
                        self._generated_at(gate, gate_received_mono),
                    )
                    acknowledged = self._save_digest_ack(
                        pending_value, manual_limits, continuation=continuation)
                    safe_unlink(self.paths.pending)
                if manual and pending_value.get("manual"):
                    return "confirmed_manual_digest", pending_value["total_message_count"]
                pending_raw = None
            else:
                same_plan = (
                    gate["digest"]["digest_date"] == pending_value["digest_date"]
                    and gate["timezone"] == pending_value["timezone"])
                # После сверки с прежней головой известно, что приёмник
                # файл не принял. Не отправлять ручной выпуск фоновым тиком
                # и не повторять просроченную попытку за пределами её окна.
                if (manual != pending_value.get("manual", False)
                        or (manual and parse_utc(gate["server_time"], "server_time")
                            - parse_utc(pending_value["cutoff_at"], "cutoff_at") >= timedelta(hours=1))):
                    same_plan = False
                if not same_plan and gate["digest"]["due"]:
                    # Preserve the old checkpoint until atomic replacement,
                    # including on a failed or empty manual attempt.
                    # The receiver accepted NONE of these ranges. Rebuild
                    # from the original floors, but never advance to the
                    # unconfirmed cursors or reuse the expired upload.
                    if continuation:
                        retry_floors = continuation["floors"] | continuation.get("retry", {})
                elif not manual and pending_value.get("manual"):
                    return "pending_digest_not_due", 0
                elif not same_plan:
                    raise ReceiverChainError(
                        "pending digest does not match remote plan")
                elif not gate["digest"]["due"]:
                    return "pending_digest_not_due", 0
                else:
                    if len(pending_raw) > gate["digest"]["max_upload_bytes"]:
                        raise RuntimeError("pending digest exceeds receiver limit")
                    await transport.upload_digest(pending_raw, revoked)
                    async with self.state_lock:
                        self._assert_active_locked(
                            revoked, source_id, chat_ids,
                            self._generated_at(gate, gate_received_mono),
                        )
                        self._save_digest_ack(pending_value, manual_limits, continuation=continuation)
                        safe_unlink(self.paths.pending)
                    return "uploaded_pending_digest", pending_value["total_message_count"]
        if not gate["digest"]["due"]:
            return "watched_not_due", 0

        if acknowledged is not None:
            last_day = date.fromisoformat(acknowledged["digest_date"])
            day = date.fromisoformat(gate["digest"]["digest_date"])
            if day < last_day or (day == last_day and not manual and not acknowledged.get("before_morning")):
                raise ReceiverChainError("receiver digest date did not advance")
        now_mono = self.monotonic()
        sequence = gate["digest"]["next_sequence"]
        if (not manual and self._last_attempt and self._last_attempt[0] == sequence
                and now_mono - self._last_attempt[1] < 300):
            return "digest_cooldown", 0
        if not manual:
            self._last_attempt = (sequence, now_mono)
        # Ключ канала рождается на каждой попытке выпуска, а не только там,
        # где нашлись сообщения: сутки без сообщений — законный выпуск, и на
        # свежем экземпляре публичный ключ иначе не появлялся бы в интерфейсе
        # до первого разговорного дня, а на DO его добавляли бы руками.
        # В общем префиксе run_once генерация стоять по-прежнему не может:
        # отказ ssh-keygen (например, ENOSPC) уносил бы с собой и monitor,
        # хотя канал — забота исключительно digest.
        await self._ensure_openrouter_key(source_id)

        cutoff = parse_utc(gate["server_time"], "server_time")
        default_floor = cutoff - self._digest_lookback(gate, acknowledged)
        # Keep the absolute lower bound only for chats with unsubmitted
        # messages. A later extension must not inherit another chat's window.
        carried = retry_floors | (acknowledged or {}).get("continuation", {}).get("floors", {})
        floors = {chat_id: (parse_utc(carried[str(chat_id)], "digest continuation")
                            if str(chat_id) in carried else default_floor)
                  for chat_id in chat_ids}
        # Равные доли сразу резервируют максимум межчатовых разделителей.
        # Иначе deferred-первая строка позже могла бы получить долю, которая
        # в точном общем prompt уже не помещается.
        per_chat_row_budget = max(1024, (
            MAX_PROMPT_BYTES - PROMPT_PREFIX_BYTES - max(0, len(chats) - 1)
        ) // len(chats))
        per_chat_budget = PROMPT_PREFIX_BYTES + per_chat_row_budget
        digest_chats: List[DigestChat] = []
        ranges: List[Dict[str, int]] = []
        skipped: List[tuple] = []
        skipped_chats: set[int] = set()
        selected_messages: Dict[int, List[Any]] = {}
        # Первый проход всегда даёт всем чатам одинаковую долю. Только потом
        # свободное место тихих чатов возвращается тем, кого реально
        # ограничил prompt budget: порядок locked chat set не должен решать,
        # кто заберёт весь лимит.
        budget_exhausted: List[tuple[int, Dict[str, Any], PeerSpec]] = []
        for chat, cursor in zip(chats, gate["digest"]["cursors"]):
            peer = PeerSpec.from_dict(chat["peer"])
            not_before = floors[chat["chat_id"]]
            start = cursor["through_message_id"]
            await self._assert_active(
                revoked, source_id, chat_ids,
                self._generated_at(gate, gate_received_mono),
            )
            # Граница выводится на КАЖДОМ выпуске и для КАЖДОГО чата, а не
            # только на первом. Чат, добавленный расширением, приходит с
            # нулевым курсором посреди живой цепочки — и пока это делалось
            # лишь при sequence=1, он вычитывался с самого начала истории:
            # 21–25.08.2026 суточный выпуск изо дня в день пересказывал
            # переписку 2023 года, продвигаясь на бюджет промпта в сутки
            # (инцидент «Петровский остров», курсор 0 → 454 при вершине 8398).
            boundary_cursor = await self._bounded_external(
                gateway.boundary_cursor(session, peer, not_before),
                TELEGRAM_FETCH_TIMEOUT_S,
            )
            await self._assert_active(
                revoked, source_id, chat_ids,
                self._generated_at(gate, gate_received_mono),
            )
            effective = max(start, boundary_cursor)
            if start and effective > start:
                # Живой чат, у которого хвост пережил окно: чаще всего он не
                # влез в бюджет промпта и провисел дольше ретроспективы.
                # Такой пропуск обязан быть виден Ивану — молча его глотать
                # нельзя. У чата, впервые вошедшего в набор (`start == 0`),
                # пропущенное — это его прежняя история, и предупреждать не о
                # чем.
                skipped.append((chat["title"], start + 1, effective))
                skipped_chats.add(chat["chat_id"])
            await self._assert_active(
                revoked, source_id, chat_ids,
                self._generated_at(gate, gate_received_mono),
            )
            fetched = await self._bounded_external(
                gateway.fetch(
                    session, peer, chat["chat_id"], effective, cutoff,
                    not_before_at=not_before, max_prompt_bytes=per_chat_budget,
                    chat_title=chat["title"], defer_oversized_first=True,
                ),
                TELEGRAM_FETCH_TIMEOUT_S,
            )
            await self._assert_active(
                revoked, source_id, chat_ids,
                self._generated_at(gate, gate_received_mono),
            )
            if fetched.through_message_id < effective:
                raise RuntimeError("Telegram digest cursor moved backwards")
            ranges.append({
                "chat_id": chat["chat_id"],
                "from_message_id_exclusive": start,
                "through_message_id": fetched.through_message_id,
                "message_count": len(fetched.messages),
            })
            if fetched.messages:
                range_index = len(ranges) - 1
                selected_messages[range_index] = fetched.messages
                digest_chats.append(DigestChat(
                    chat["title"], fetched.messages,
                    supergroup_link_prefix(chat["chat_id"]),
                ))
            if fetched.budget_exhausted:
                budget_exhausted.append((len(ranges) - 1, chat, peer))

        # `prompt_size` с sentinel-нумерацией консервативнее итогового
        # `render_digest_prompt`, поэтому остаток нельзя перепродать даже
        # при двузначных n. Повторный fetch строго ограничен тем же daily
        # cutoff и timeout; он не выполняется вне уже разрешённого выпуска.
        used_rows = sum(
            prompt_size(messages, chats[range_index]["title"])
            - PROMPT_PREFIX_BYTES
            for range_index, messages in selected_messages.items()
        )
        # Отдельные `prompt_size` уже учитывают переводы между строками
        # одного чата. При сборке общего prompt между непустыми чатами есть
        # ещё один `\n`; не вычесть его здесь — перепродать байт и выйти за
        # точный общий предел после refill.
        inter_chat_newlines = max(0, len(selected_messages) - 1)
        # Отложенная первая строка не израсходовала свою fair-долю, но не
        # отдала её busy соседу: refill должен сначала вернуть этот резерв
        # самому чату. Он также добавит хотя бы обрезанную строку, поэтому
        # резервируем будущие межчатовые разделители. exact guard ниже
        # остаётся последним барьером.
        deferred_chat_count = sum(
            range_index not in selected_messages
            for range_index, _, _ in budget_exhausted
        )
        refill_inter_chat_newlines = (
            max(0, len(selected_messages) + deferred_chat_count - 1)
            - inter_chat_newlines
        )
        free_rows = (
            MAX_PROMPT_BYTES - PROMPT_PREFIX_BYTES - used_rows
            - inter_chat_newlines - refill_inter_chat_newlines
            - deferred_chat_count * per_chat_row_budget
        )
        remaining_ranges = {index: (chat, peer)
                            for index, chat, peer in budget_exhausted}
        if budget_exhausted:
            refill_share = max(0, free_rows) // len(budget_exhausted)
            for range_index, chat, peer in budget_exhausted:
                existing = selected_messages.get(range_index, [])
                reserved_share = per_chat_row_budget if not existing else 0
                if reserved_share + refill_share <= 0:
                    continue
                refill_budget = (
                    prompt_size(existing, chat["title"])
                    + refill_share
                    + reserved_share
                )
                before = ranges[range_index]["through_message_id"]
                await self._assert_active(
                    revoked, source_id, chat_ids,
                    self._generated_at(gate, gate_received_mono),
                )
                refill_generated_at = self._generated_at(
                    gate, gate_received_mono)
                if refill_generated_at >= parse_utc(
                        gate["digest"]["accept_until"], "accept_until"):
                    raise RuntimeError("digest refill exceeded receiver window")
                refill = await self._bounded_external(
                    gateway.fetch(
                        session, peer, chat["chat_id"], before, cutoff,
                        not_before_at=floors[chat["chat_id"]], max_prompt_bytes=refill_budget,
                        chat_title=chat["title"], prefix_messages=existing,
                        defer_oversized_first=(refill_budget < MAX_PROMPT_BYTES),
                    ),
                    TELEGRAM_FETCH_TIMEOUT_S,
                )
                await self._assert_active(
                    revoked, source_id, chat_ids,
                    self._generated_at(gate, gate_received_mono),
                )
                if refill.through_message_id < before:
                    raise RuntimeError("Telegram digest cursor moved backwards")
                ranges[range_index]["through_message_id"] = refill.through_message_id
                ranges[range_index]["message_count"] += len(refill.messages)
                if not refill.budget_exhausted:
                    del remaining_ranges[range_index]
                if refill.messages:
                    if existing:
                        existing.extend(refill.messages)
                    else:
                        existing = refill.messages
                        selected_messages[range_index] = existing
                        digest_chats.append(DigestChat(
                            chat["title"], existing,
                            supergroup_link_prefix(chat["chat_id"]),
                        ))

        async def assert_digest_window(operation: str) -> None:
            now = self._generated_at(gate, gate_received_mono)
            await self._assert_active(revoked, source_id, chat_ids, now)
            if self._generated_at(gate, gate_received_mono) >= parse_utc(
                    gate["digest"]["accept_until"], "accept_until"):
                raise RuntimeError(f"digest {operation} exceeded receiver window")

        async def before_fallback() -> None:
            await assert_digest_window("fallback")

        async def fetch_next_batch() -> List[DigestChat]:
            selected: Dict[int, List[Any]] = {}
            indices = list(remaining_ranges)
            available = MAX_PROMPT_BYTES - PROMPT_PREFIX_BYTES - len(indices) + 1

            async def fetch_more(index: int, share: int) -> None:
                nonlocal available
                chat, peer = remaining_ranges[index]
                prefix = selected.get(index, [])
                current_size = prompt_size(prefix, chat["title"])
                await assert_digest_window("fetch")
                atomic_write_bytes(self.paths.heartbeat, b"ok\n", 0o600)
                cursor = ranges[index]["through_message_id"]
                fetched = await self._bounded_external(
                    gateway.fetch(
                        session, peer, chat["chat_id"], cursor, cutoff,
                        not_before_at=floors[chat["chat_id"]], max_prompt_bytes=current_size + share,
                        chat_title=chat["title"], prefix_messages=prefix,
                        defer_oversized_first=(current_size + share < MAX_PROMPT_BYTES),
                    ),
                    TELEGRAM_FETCH_TIMEOUT_S,
                )
                await assert_digest_window("fetch")
                if fetched.through_message_id < cursor:
                    raise RuntimeError("Telegram digest cursor moved backwards")
                ranges[index]["through_message_id"] = fetched.through_message_id
                ranges[index]["message_count"] += len(fetched.messages)
                if not fetched.budget_exhausted:
                    del remaining_ranges[index]
                if fetched.messages:
                    selected[index] = prefix + fetched.messages
                    available -= prompt_size(selected[index], chat["title"]) - current_size

            # Repeat the fair first pass. Share unused space only among the
            # chats that still have text left.
            fair_share = available // len(indices)
            for index in indices:
                await fetch_more(index, fair_share)
            unfinished = list(remaining_ranges)
            if unfinished and not selected:
                # Even the first row can exceed a fair share. Give it a full
                # batch and leave the other cursors where they are.
                await fetch_more(unfinished[0], MAX_PROMPT_BYTES - PROMPT_PREFIX_BYTES)
                if unfinished[0] in remaining_ranges:
                    remaining_ranges[unfinished[0]] = remaining_ranges.pop(unfinished[0])
            elif unfinished:
                extra = available // len(unfinished)
                if extra:
                    for index in unfinished:
                        await fetch_more(index, extra)
            return [DigestChat(chats[index]["title"], selected[index],
                               supergroup_link_prefix(chats[index]["chat_id"]))
                    for index in indices if index in selected]

        digest = ""
        llm_usage = None
        model_used = settings["openrouter_model"]
        parts = []
        analyzed_batches = []
        if digest_chats or remaining_ranges:
            layout = self._digest_layout(settings, gate["digest"]["digest_date"])
            tunnel = self.tunnel_factory(self.paths, settings["upload"])
            await tunnel.start()
            try:
                batch = digest_chats
                for _ in range(MAX_DAILY_DIGEST_BATCHES):
                    if not batch:
                        if not remaining_ranges:
                            break
                        batch = await fetch_next_batch()
                        if not batch:
                            if remaining_ranges:
                                raise RuntimeError("Telegram digest did not advance")
                            break
                    render_digest_prompt(batch)
                    batch_layout = layout
                    if parts or remaining_ranges:
                        titles = {chat.title for chat in batch}
                        batch_layout = DigestLayout(
                            layout.digest_date,
                            tuple(chat for chat in layout.chats if chat.title in titles),
                            layout.rich,
                        )
                    await assert_digest_window("model call")
                    atomic_write_bytes(self.paths.heartbeat, b"ok\n", 0o600)
                    parts.append(await self._bounded_external(
                        self.digest_function(
                            batch, settings["openrouter_model"],
                            credentials["openrouter_api_key"], revoked,
                            before_fallback, batch_layout,
                        ),
                        OPENROUTER_TIMEOUT_S,
                    ))
                    tunnel.ensure_alive()
                    analyzed_batches.append((batch, getattr(parts[-1], "answer", None)))
                    batch = []
            finally:
                await tunnel.stop()
        total = sum(row["message_count"] for row in ranges)
        if parts:
            if len(parts) == 1:
                digest = str(parts[0])
            else:
                digest = render_digest_batches(analyzed_batches, layout)
            usages = [getattr(part, "llm_usage", None) for part in parts]
            if all(usage is not None for usage in usages):
                llm_usage = {
                    key: (sum(usage[key] for usage in usages)
                          if all(usage[key] is not None for usage in usages) else None)
                    for key in usages[0]
                }
                if len(usages) > 1:
                    # Sunny reports max(cost, upstream_cost) for one artifact.
                    # Compute that maximum per bill before adding mixed bills.
                    # Порция подписки Claude Max (0.3.7) счёта не имеет, а не
                    # потеряла его: в смешанный день cost — сумма счетов
                    # OpenRouter-порций. OpenRouter-порция без счёта по-прежнему
                    # делает итог неизвестным.
                    paid = [usage for part, usage in zip(parts, usages)
                            if not (getattr(part, "model", None) == SUBSCRIPTION_MODEL
                                    and usage["cost"] is None
                                    and usage["upstream_cost"] is None)]
                    bills = [max(value for value in (usage["cost"], usage["upstream_cost"])
                                 if value is not None)
                             for usage in paid
                             if usage["cost"] is not None or usage["upstream_cost"] is not None]
                    llm_usage["cost"] = (
                        sum(bills) if paid and len(bills) == len(paid) else None)
            models = {getattr(part, "model", None) or model_used for part in parts}
            model_used = next(iter(models)) if len(models) == 1 else "multiple"
            if any(getattr(part, "fallback_after_refusal", False) for part in parts):
                note = FALLBACK_DIGEST_NOTE if len(parts) == 1 else (
                    f"[часть выпуска собрана запасной моделью {FALLBACK_MODEL_LABEL}]")
                digest = prepend_digest_note(digest, note, MAX_DIGEST_CHARS)
        if skipped and total:
            digest = prepend_digest_note(
                digest, digest_skip_note(skipped), MAX_DIGEST_CHARS)
        elif skipped:
            # An empty payload cannot carry a text warning. Preserve the old
            # cursor until a later issue can announce the skipped interval.
            for row in ranges:
                if row["chat_id"] in skipped_chats:
                    row["through_message_id"] = row["from_message_id_exclusive"]
        if remaining_ranges:
            digest = append_continuation(digest, MAX_DIGEST_CHARS)
        await self._assert_active(
            revoked, source_id, chat_ids,
            self._generated_at(gate, gate_received_mono),
        )
        if manual and not total:
            return "manual_empty", 0
        usage_kwargs = ({"llm_usage": llm_usage}
                        if llm_usage is not None else {})
        payload = build_digest_upload(
            source_id=source_id, gate=gate, chat_ranges=ranges, digest=digest,
            model=model_used,
            generated_at=self._generated_at(gate, gate_received_mono),
            **usage_kwargs,
        )
        pending = canonical_digest_bytes(payload)
        limit = gate["digest"]["max_upload_bytes"]
        if len(pending) > limit:
            # Приёмник объявляет свой потолок в gate, и он может быть НИЖЕ
            # нашего: приложение обновляется раньше приёмника, иначе тот
            # объявил бы потолок, которого мы ещё не умеем принимать, и
            # уронил бы вместе с дайджестом монитор упоминаний. В этот зазор
            # выпуск не должен пропадать целиком — лучше отдать начало и
            # сказать вслух, что хвост срезан.
            digest = self._fit_digest(digest, limit, lambda text: len(
                canonical_digest_bytes(build_digest_upload(
                    source_id=source_id, gate=gate, chat_ranges=ranges,
                    digest=text, model=model_used,
                    generated_at=self._generated_at(gate, gate_received_mono),
                    **usage_kwargs,
                ))), continuation=bool(remaining_ranges))
            payload = build_digest_upload(
                source_id=source_id, gate=gate, chat_ranges=ranges,
                digest=digest, model=model_used,
                generated_at=self._generated_at(gate, gate_received_mono),
                **usage_kwargs,
            )
            pending = canonical_digest_bytes(payload)
        continuation = None
        if remaining_ranges or retry_floors:
            # Until receipt even an already analyzed chat must survive an
            # expired plan. Only genuinely unfinished chats go into the ACK.
            unfinished, retry = {}, {}
            for index, row in enumerate(ranges):
                chat_id = row["chat_id"]
                if index in remaining_ranges:
                    unfinished[str(chat_id)] = floors[chat_id].isoformat()
                elif row["message_count"]:
                    retry[str(chat_id)] = floors[chat_id].isoformat()
            if unfinished or retry:
                continuation = self._continuation(payload["content_sha256"], unfinished, retry)
        async with self.state_lock:
            self._assert_active_locked(
                revoked, source_id, chat_ids,
                self._generated_at(gate, gate_received_mono),
            )
            if continuation:
                local = dict(payload, continuation=continuation)
                self._validate_continuation(local, chat_ids)
                atomic_write_json(self.paths.pending, local)
            else:
                atomic_write_bytes(self.paths.pending, pending, 0o600)
        await transport.upload_digest(pending, revoked)
        async with self.state_lock:
            self._assert_active_locked(
                revoked, source_id, chat_ids,
                self._generated_at(gate, gate_received_mono),
            )
            self._save_digest_ack(payload, manual_limits, continuation=continuation)
            safe_unlink(self.paths.pending)
        self._last_attempt = None
        return "uploaded_digest", total

    @staticmethod
    def _fit_digest(digest: str, limit: int,
                    size_of: Callable[[str], int], *, continuation=False) -> str:
        """Уложить выпуск в потолок приёмника, срезав хвост по строкам."""
        fitted = fit_by_lines(digest, size_of, limit, continuation=continuation)
        if fitted is None:
            raise RuntimeError("digest exceeds receiver max_upload_bytes")
        return fitted

    async def _ensure_openrouter_key(self, source_id: str) -> None:
        """Догенерировать ключ канала на уже настроенном экземпляре.

        Ключи фиксируются один раз, при lock'е чатов, а канал до OpenRouter
        появился позже (0.2.7). Без этого обновлённый экземпляр остался бы без
        ключа и дайджест не собрался бы — молча, по отсутствию файла. Публичная
        часть показывается в интерфейсе: её надо добавить на DO с
        `permitopen="openrouter.ai:443"`."""
        if self.paths.openrouter_key.exists():
            return
        unlink_atomic_material((
            self.paths.openrouter_key, self.paths.openrouter_public_key))
        await self._bounded_external(
            self.openrouter_keygen_function(self.paths, source_id),
            KEYGEN_TIMEOUT_S)

    async def run_once(self) -> Dict[str, Any]:
        """Тик наблюдения; замена протухшего адреса запускается после него.

        Авторезолв берёт `run_lock` сам, поэтому стартовать его изнутри тика
        значило бы заставить ждать конца этого же тика — а мёртвый маршрут
        растягивает тик на десятки минут (по 180 с на чат плюс дайджест).
        Попытка сгорала бы вместе с получасовым cooldown."""
        try:
            return await self._run_once_locked()
        finally:
            self._maybe_start_vpn_reresolve()

    async def run_manual_digest(self, *, mark_read: bool) -> Dict[str, Any]:
        # Отдельный вход только из подписанной операции Guardian. Никаких
        # фоновых повторов или запуска замены маршрута после нажатия.
        return await self._run_once_locked(manual_read=mark_read)

    async def _run_once_locked(self, *, manual_read: Optional[bool] = None) -> Dict[str, Any]:
        """Тик раз в пять минут: Telegram — только когда без него нельзя.

        13.09.2026: поминутный проход по Telegram держал аккаунт Ивана
        «в сети» круглые сутки. Теперь каждый тик делает только локальные
        проверки и authenticated gate к приёмнику (SSH, мимо VPN). VPN,
        gateway и Telegram поднимаются лишь для служебной работы цепочки
        monitor (активация, расширение, pending-артефакт) или для утреннего
        прохода — выпуск и пометка прочитанным в окне приёмника. Остальные
        тики — "idle" и счётчик stall не трогают вовсе: без обращения к
        Telegram нечего считать ни провалом, ни успехом."""
        async with self.run_lock:
            current_task = asyncio.current_task()
            self._active_run_task = current_task
            revoked = self.revoked
            failed_chat_count = 0
            contact: Optional[_TelegramContact] = None
            try:
                async with self.state_lock:
                    self._require_no_revocation_warning()
                    settings = load_settings(self.paths)
                    credentials = load_credentials(self.paths)
                    if not settings["chat_locked"] or not self.paths.chat_locked.exists():
                        raise RuntimeError("chats are not locked")
                    if not consent_active(settings, self.clock()):
                        raise RuntimeError("consent is expired")
                    if not self.paths.watch_state.exists():
                        return self._write_status(
                            last_run_at=self.clock().isoformat(),
                            last_result="activation_required", last_error_type=None,
                        )
                    session = self._session_text()
                    source_id = settings["source_id"]
                async with self.state_lock:
                    chat_ids = [row["chat_id"] for row in settings["chats"]]
                    upload_config = dict(settings["upload"])
                transport = self.transport_factory(self.paths, upload_config)
                manual = manual_read is not None
                gate, gate_received_mono = await self._fresh_gate(
                    transport, source_id, chat_ids, revoked, manual=manual)
                watch = self._load_watch_state(source_id, chat_ids)
                self._verify_monitor_chain(
                    watch, gate,
                    self._read_pending(self.paths.monitor_pending, "monitor"))
                service = self._monitor_service_needed(watch, gate)
                activating = watch["phase"] != "active"
                if manual and service:
                    raise ReceiverChainError("finish activation before manual issue")
                if not service and not self._morning_pass_needed(
                        gate, source_id, chat_ids):
                    return self._write_status(
                        last_run_at=self.clock().isoformat(),
                        last_result="idle", last_error_type=None,
                        pending_digest_upload=self.paths.pending.exists(),
                        pending_monitor_upload=self.paths.monitor_pending.exists(),
                        failed_chat_count=0,
                    )
                await self._ensure_vpn()
                self._require_current_epoch(revoked)
                # Gate живёт через ssh к приёмнику, мимо VPN, поэтому свежий
                # gate рядом с молчащим Telegram — подпись мёртвого маршрута.
                # Но судить надо по ответам самого Telegram, а не по любому
                # отказу после gate: см. `_TelegramContact`.
                gateway = contact = _TelegramContact(self._gateway(credentials))
                service_error_type = None
                if service:
                    try:
                        gate, gate_received_mono, failed_chat_count = (
                            await self._run_monitor(
                                gate, gate_received_mono, transport, gateway,
                                settings, session, revoked,
                            ))
                    except asyncio.TimeoutError:
                        # 2026-08-14: one hanging active-monitor operation
                        # consumed the aggregate deadline on every tick and
                        # starved the independent daily stream. Baseline
                        # transitions remain fail-closed; active state
                        # continues only from a fresh, authenticated gate.
                        watch = self._load_watch_state(source_id, chat_ids)
                        if watch["phase"] != "active":
                            raise
                        service_error_type = "TimeoutError"
                        failed_chat_count = len(chat_ids)
                        gate, gate_received_mono = await self._fresh_gate(
                            transport, source_id, chat_ids, revoked)
                watch = self._load_watch_state(source_id, chat_ids)
                if watch["phase"] != "active":
                    self._note_telegram_contact(contact)
                    return self._write_status(
                        last_run_at=self.clock().isoformat(),
                        last_result="baseline_read_pending", last_error_type=None,
                        read_ack_result="read_ack_partial", read_ack_error_type=None,
                        failed_chat_count=failed_chat_count,
                    )
                if not self._morning_pass_needed(gate, source_id, chat_ids):
                    self._note_telegram_contact(contact)
                    baseline_result = {}
                    if activating:
                        # Активация могла занять несколько тиков. Проверяем
                        # весь набор, включая темы успешно записанных групп.
                        failed_chat_count = sum(
                            row["read_acked_through_message_id"]
                            > self._topics_confirmed.get(row["chat_id"], 0)
                            for row, chat in zip(watch["chats"], settings["chats"])
                            if PeerSpec.from_dict(chat["peer"]).kind == "channel")
                        baseline_result = dict(
                            read_ack_result="read_ack_partial" if failed_chat_count else "read_acked",
                            read_ack_error_type=None)
                    return self._write_status(
                        last_run_at=self.clock().isoformat(),
                        last_result="monitor_service_done",
                        last_error_type=service_error_type,
                        pending_digest_upload=self.paths.pending.exists(),
                        pending_monitor_upload=self.paths.monitor_pending.exists(),
                        failed_chat_count=failed_chat_count,
                        **baseline_result,
                    )
                changes = await self._run_morning_pass(
                    gate, gate_received_mono, transport, gateway, settings,
                    credentials, session, revoked, manual_read=manual_read,
                )
                if not manual:
                    self._note_telegram_contact(contact)
                if not activating or not changes.get("read_ack_result"):
                    changes["failed_chat_count"] = max(
                        failed_chat_count, changes["failed_chat_count"])
                changes["last_error_type"] = (
                    changes["last_error_type"] or service_error_type)
                return self._write_status(
                    last_run_at=self.clock().isoformat(),
                    pending_digest_upload=self.paths.pending.exists(),
                    pending_monitor_upload=self.paths.monitor_pending.exists(),
                    **changes,
                )
            except asyncio.CancelledError:
                return self._write_status(
                    last_run_at=self.clock().isoformat(), last_result="revoked",
                    last_error_type=None,
                    pending_digest_upload=self.paths.pending.exists(),
                    pending_monitor_upload=self.paths.monitor_pending.exists(),
                    failed_chat_count=0,
                )
            except Exception as exc:
                # Протухший адрес чаще отдаёт быстрый отказ, чем зависание:
                # переиспользованный другим арендатором IP отвечает RST, и
                # Telethon поднимает ConnectionError задолго до таймаута.
                # Считать stall'ом только TimeoutError значило бы не увидеть
                # ровно тот отказ, ради которого всё и делалось. Но считается
                # только отказ самого Telegram: разрыв цепочки приёмника,
                # сбой VPN или выгрузки, случившийся до первой операции или
                # после ответившей, о маршруте ничего не говорит.
                if manual_read is None:
                    self._note_telegram_contact(contact)
                return self._write_status(
                    last_run_at=self.clock().isoformat(), last_result="error",
                    last_error_type=type(exc).__name__,
                    pending_digest_upload=self.paths.pending.exists(),
                    pending_monitor_upload=self.paths.monitor_pending.exists(),
                    failed_chat_count=failed_chat_count,
                )
            finally:
                if self._active_run_task is current_task:
                    self._active_run_task = None

    async def close(self) -> None:
        """Cancel collector work and reap the app-scoped VPN child."""
        # Process shutdown is also a terminal credential epoch. A cancelled
        # repair must not restart the old child merely for close() to stop it.
        self.revoked.set()
        await self._cancel_active_operations()
        async with self.state_lock:
            await self._stop_vpn()

    def trigger_run(self) -> bool:
        if self._run_task is not None and not self._run_task.done():
            return False
        self._run_task = asyncio.create_task(self.run_once())
        return True

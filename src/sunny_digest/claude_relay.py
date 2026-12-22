"""Звено подписки Claude Max: одна порция выпуска через форсированную команду DO.

Решение Ивана 21.12.2026: сводку пишет Opus 5.5 по подписке Max через шлюз
`sunny-claude-gateway` на DO, а прежний путь OpenRouter с ZDR остаётся
резервом. Звено узкое по построению: ключ туннеля, учётка `sunny-chats-claude`
с ForceCommand-релеем, без форвардов. Форму запроса к шлюзу (system, модель,
effort) собирает релей на DO, отсюда уходит только промпт порции.

Протокол — строки JSON с `\\n`: релей первой строкой шлёт `ready` или итоговый
отказ; только после `ready` и свежей проверки lease клиент пишет одну строку
запроса и держит stdin открытым до итоговой строки (EOF раньше — отмена на DO).
Любой сбой звена — `OpenRouterError` с кодом `subscription_error` и закрытым
уточнением: ни текста ответа, ни промпта, ни stderr ssh в отказе нет.
"""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, Dict, Union

from .memory_guard import verify_native_child
from .model_lease import require_lease
from .openrouter import OpenRouterError, _NOT_JSON, _parse_answer_json
from .ssh_transport import _finish_process_cleanup
from .storage import canonical_json_bytes
from .version import MAX_PROMPT_BYTES

# Нативный id модели шлюза, константа релиза (как FALLBACK_MODEL): factory
# reset не нужен, включает звено только согласие со scope подписки.
SUBSCRIPTION_MODEL = "claude-opus-5-5"
RELAY_USER = "sunny-chats-claude"
RELAY_VERB = "chats-claude-v1"
READY_SCHEMA = "sunny.chats-claude.ready.v1"
REQUEST_SCHEMA = "sunny.chats-claude.request.v1"
RESULT_SCHEMA = "sunny.chats-claude.result.v1"
# Ожидание первой строки от запуска ssh покрывает TCP (ConnectTimeout 15 с), обмен
# ключами, вход с PAM и запуск релея; проверки релея (выключатель, flock,
# счётчик) мгновенны. План: connect ≤ 15 с + ready ≤ 15 с; ревью 21.12.2026 —
# прежние 15 с на всё вместе обрывали бы медленный вход в `transport` с паузой
# подписки на 30 мин (форварду туннеля на тот же DO отведено 20 с). Бюджет
# порции: 30 с + релей 180 с ≤ job.timeout_s 210 < бюджет job 235 с.
CONNECT_TIMEOUT_S = 15
READY_TIMEOUT_S = CONNECT_TIMEOUT_S + 15
# После итоговой строки релей выходит сам; дольше ждать незачем — добьёт уборка.
RELAY_EXIT_GRACE_S = 5
MAX_READY_LINE_BYTES = 4 * 1024
# = MAX_IPC_BYTES: больше итоговая строка всё равно не прошла бы job result.
MAX_RELAY_RESPONSE_BYTES = 512 * 1024
# Как MAX_WORKER_REQUEST_BYTES: экранирование JSON может удвоить промпт.
MAX_RELAY_REQUEST_BYTES = 2 * MAX_PROMPT_BYTES + 8 * 1024
MAX_RELAY_TEXT_BYTES = 256 * 1024
# Закрытый набор кодов релея; незнакомый код — `unclassified`, а не эхо
# строки с DO в статус.
RELAY_CODES = frozenset({
    "auth", "quota", "timeout", "unavailable", "invalid_response",
    "invalid_request", "unsupported_request", "refusal", "disabled", "busy",
    "daily_limit", "bad_request", "response_too_large", "internal",
})


def _failure(detail: str) -> OpenRouterError:
    # Отдельный код, а не finish_reason: `is_refusal` не должен увести отказ
    # подписки прямо в GLM мимо OpenRouter Opus.
    return OpenRouterError(
        "subscription relay failed", "subscription_error", detail=detail)


def relay_args(host: str, port: int, identity: Union[str, Path],
               known_hosts: Union[str, Path]) -> list[str]:
    """Опции `SSHTransport._args` плюс keepalive и предел подключения."""
    return [
        "ssh", "-F", "/dev/null", "-T",
        "-i", str(identity),
        "-p", str(port),
        "-o", "BatchMode=yes",
        "-o", "IdentitiesOnly=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={known_hosts}",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "HostKeyAlgorithms=ssh-ed25519",
        "-o", "PubkeyAcceptedAlgorithms=ssh-ed25519",
        "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no",
        "-o", "ClearAllForwardings=yes",
        "-o", "PermitLocalCommand=no",
        "-o", "ProxyCommand=none",
        "-o", "ProxyJump=none",
        "-o", "UpdateHostKeys=no",
        "-o", "RequestTTY=no",
        "-o", "LogLevel=ERROR",
        "-o", "ServerAliveInterval=10",
        "-o", "ServerAliveCountMax=3",
        "-o", f"ConnectTimeout={CONNECT_TIMEOUT_S}",
        f"{RELAY_USER}@{host}",
        RELAY_VERB,
    ]


class _Lines:
    """Строки stdout ssh с пределом размера, без readline и его 64 КиБ."""

    def __init__(self, stream: Any) -> None:
        self.stream = stream
        self.buffer = bytearray()

    async def line(self, limit: int, oversize: OpenRouterError) -> bytes:
        while True:
            end = self.buffer.find(b"\n")
            if end >= 0:
                if end + 1 > limit:
                    raise oversize
                line = bytes(self.buffer[:end + 1])
                del self.buffer[:end + 1]
                return line
            if len(self.buffer) > limit:
                raise oversize
            chunk = await self.stream.read(
                min(64 * 1024, limit + 1 - len(self.buffer)))
            if not chunk:
                # Отказ входа, обрыв или неполная строка: служебный вывод ssh
                # не читается вовсе (stderr в DEVNULL).
                raise _failure("transport")
            self.buffer.extend(chunk)


def _decode(line: bytes) -> Dict[str, Any]:
    from .job_contracts import strict_json
    try:
        return strict_json(line)
    except ValueError:
        raise _failure("transport") from None


def _tokens(raw: Any) -> Any:
    return raw if type(raw) is int and raw >= 0 else None


def _relay_refusal(value: Dict[str, Any]) -> OpenRouterError:
    if (set(value) != {"schema", "ok", "code"} or value["ok"] is not False
            or not isinstance(value["code"], str)):
        return _failure("transport")
    return _failure(value["code"] if value["code"] in RELAY_CODES else "unclassified")


def _parse_result(value: Dict[str, Any]) -> Dict[str, Any]:
    if value.get("schema") != RESULT_SCHEMA or type(value.get("ok")) is not bool:
        raise _failure("transport")
    if value["ok"] is False:
        raise _relay_refusal(value)
    if set(value) != {"schema", "ok", "finish_reason", "text", "usage"}:
        raise _failure("transport")
    finish_reason, text, usage = value["finish_reason"], value["text"], value["usage"]
    if (finish_reason not in ("stop", "length") or not isinstance(text, str)
            or not isinstance(usage, dict)):
        raise _failure("transport")
    try:
        size = len(text.encode("utf-8"))
    except UnicodeEncodeError:
        raise _failure("transport") from None
    if size > MAX_RELAY_TEXT_BYTES:
        raise OpenRouterError(
            "subscription answer exceeds size limit", "response_too_large")
    # В core/llm.py length — успех с пометкой, но обрезанный JSON выпуску
    # не годится: порция уходит в резерв.
    if finish_reason == "length":
        raise _failure("length")
    parsed, recovered = _parse_answer_json(text)
    if parsed is _NOT_JSON:
        raise _failure("content_not_json")
    return {
        "answer": parsed,
        # Ровно пять ключей validate_llm_usage: лишний (cached_tokens) сделал
        # бы из успеха structure_invalid, а неизвестные токены — null, не 0.
        "usage": {
            "prompt_tokens": _tokens(usage.get("prompt_tokens")),
            "completion_tokens": _tokens(usage.get("completion_tokens")),
            "reasoning_tokens": None, "cost": None, "upstream_cost": None,
        },
        "meta": {"recovered": True} if recovered else {},
    }


async def _relay_exit(process: Any) -> None:
    """Итоговая строка получена: EOF в stdin и штатный выход ssh.

    Как воркер OpenRouter, процесс собирается своим выходом, а не сигналом:
    сигнал уже вышедшему ssh гонится с наблюдателем дочерних процессов."""
    process.stdin.close()
    try:
        await asyncio.wait_for(process.wait(), RELAY_EXIT_GRACE_S)
    except asyncio.TimeoutError:
        pass


async def _exchange(process: Any, job: Dict[str, Any], request: bytes) -> Dict[str, Any]:
    if process.stdin is None or process.stdout is None:
        raise _failure("transport")
    lines = _Lines(process.stdout)
    try:
        first = await asyncio.wait_for(
            lines.line(MAX_READY_LINE_BYTES, _failure("transport")),
            READY_TIMEOUT_S)
    except asyncio.TimeoutError:
        raise _failure("transport") from None
    value = _decode(first)
    if value != {"schema": READY_SCHEMA}:
        # Выключатель, занятость, суточный потолок: промпт не уходит вовсе.
        await _relay_exit(process)
        if value.get("schema") == RESULT_SCHEMA:
            raise _relay_refusal(value)
        raise _failure("transport")
    # Как проверка lease на connect/send у _TunnelHTTPSConnection: сон хоста
    # между ready и записью не должен выпустить промпт по старому гранту.
    require_lease(job)
    try:
        process.stdin.write(request)
        await process.stdin.drain()
    except (BrokenPipeError, ConnectionResetError):
        raise _failure("transport") from None
    # stdin открыт до итоговой строки: EOF релей читает как отмену запроса.
    result = await lines.line(MAX_RELAY_RESPONSE_BYTES, OpenRouterError(
        "subscription response exceeds size limit", "response_too_large"))
    await _relay_exit(process)
    return _parse_result(_decode(result))


async def fetch_subscription(job: Dict[str, Any], identity: Union[str, Path],
                             known_hosts: Union[str, Path]) -> Dict[str, Any]:
    """Одна порция по подписке: `{answer, usage, meta}` или OpenRouterError."""
    request = canonical_json_bytes(
        {"schema": REQUEST_SCHEMA, "prompt": job["prompt"]}) + b"\n"
    if len(request) > MAX_RELAY_REQUEST_BYTES:
        raise _failure("request_too_large")
    access = job["model_access"]
    process = await asyncio.create_subprocess_exec(
        *relay_args(access["host"], access["port"], identity, known_hosts),
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL)
    # create_task не запускает обмен до первого await: проверка дочернего
    # процесса идёт раньше любого байта в его stdin.
    exchange = asyncio.create_task(_exchange(process, job, request))
    try:
        verify_native_child(process.pid)
        done, _ = await asyncio.wait((exchange,), timeout=job["timeout_s"])
        if exchange not in done:
            raise _failure("timeout")
        return exchange.result()
    finally:
        # ssh убит и собран на любом выходе, отмена во время сборки не теряется.
        if await _finish_process_cleanup(process, exchange):
            raise asyncio.CancelledError

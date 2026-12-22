from __future__ import annotations

import asyncio
import json
import math
import re
import sys
import http.client
import socket
import ssl
import urllib.error
import urllib.request
from typing import Any, Awaitable, Callable, Dict, List, Optional

from .contracts import validate_digest_text, validate_llm_usage
from .openrouter_tunnel import TUNNEL_HOST, TUNNEL_PORT
from .layout import VOLUME_SOFT_LIMIT, ChatMeta, DigestLayout, render_layout
from .models import DigestChat
from .prompting import (
    digest_material_urls,
    digest_message_texts,
    digest_sender_names,
    digest_sources,
    fit_by_lines,
    render_digest_prompt,
)
from .storage import canonical_json_bytes
from .version import MAX_DIGEST_CHARS, MAX_PROMPT_BYTES
from .model_lease import require_lease


OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
OPUS_55_MODEL = "anthropic/claude-opus-5.5"
# Запасная модель — только на отказ основной (решение Ивана 03.10.2026).
# 02–03.10 Opus 5.5 26 попыток подряд отвечал `content_filter`/`refusal` на
# одну и ту же переписку, а растянутая ретроспектива держала этот кусок в
# каждом следующем запросе: без второй модели выпусков не было бы вовсе.
# Модель и хосты зашиты в релиз, а не в настройки: UI их не меняет, factory
# reset не нужен. Хосты — закрытый список американских и европейских
# провайдеров (решение Ивана: не китайская юрисдикция); allowlist, а не
# ignore, чтобы новый хост не проскочил сам. ZDR и data_collection=deny
# остаются, require_parameters не пускает туда, где нет response_format.
FALLBACK_MODEL = "z-ai/glm-5.3"
FALLBACK_MODEL_LABEL = "GLM-5.3"
FALLBACK_PROVIDERS = (
    "fireworks", "together", "deepinfra", "baseten", "crusoe", "parasail",
    "digitalocean", "modal", "mistral", "nebius",
)
NOTHING_NOTABLE = "За сутки в чатах не было ничего существенного."
# Запрос обязан идти через DO: прямой путь из домашней сети отбивает фильтр
# (`Access denied by security policy`), а через VLESS-туннель Cloudflare
# отвечает 403 с любого узла (инцидент 2026-08-17/18). Дроплет openrouter.ai
# отдаёт штатно, поэтому соединение идёт сквозь ssh-форвард до него.
#
# Адрес локального конца туннеля, НЕ прокси: ssh форвардит на openrouter.ai:443
# напрямую, а TLS остаётся сквозным — ни DO, ни ssh тела запроса не видят.
# Имя хоста для проверки сертификата и SNI задаётся отдельно, иначе python
# проверял бы сертификат против 127.0.0.1 и соединение падало бы.
# Ответ теперь структурный и вмещает выпуск целиком: 24 000 UTF-16
# единиц кириллицы — это уже ~48 КБ UTF-8, плюс JSON-обвязка и
# экранирование. Потолок держится выше того, что физически способен
# выдать max_tokens, чтобы предел ставила модель, а не наш буфер.
MAX_RESPONSE_BYTES = 256 * 1024
# The prompt is JSON lines. Escaping its quotes, backslashes and newlines in
# the worker request can double its UTF-8 byte count. The fixed fields, bounded
# model and API key, and two lease deadlines fit in the remaining 8 KiB.
MAX_WORKER_REQUEST_BYTES = 2 * MAX_PROMPT_BYTES + 8 * 1024
# v3: воркер отдаёт СТРУКТУРУ ответа модели, а текст со ссылками
# собирает родитель. Карта «номер → t.me-ссылка» живёт только там,
# поэтому message_id и peer_id не попадают даже в подпроцесс.
WORKER_SCHEMA = "sunny.personal-chats.openrouter-worker.v3"
WORKER_TERMINATE_GRACE_S = 2.0
# 04.10.2026 пять попыток подряд упали `worker_timeout` на 100 с: промпт
# растянутой ретроспективы вырос до ~33 тыс. токенов, а выпуск Opus 5.5 в
# 5800 выходных токенов плюс размышление писался дольше; уложилась лишь
# шестая (66 с), и оборванные генерации всё равно оплачены. Удачные выпуски
# идут 60–70 с — лимит с двойным запасом. HTTP-таймаут (на чтение сокета)
# ниже предела воркера, чтобы воркер успел вернуть классифицированный отказ.
WORKER_TIMEOUT_S = 210
HTTP_TIMEOUT_S = 200
_SENDER_ALIAS = re.compile(r"(?<![\w-])participant-[1-9][0-9]*(?![\w-])", re.IGNORECASE)


# Код отказа выпуска для статуса и журнала прогонов. 02.10.2026 тринадцать
# попыток подряд дошли до модели и были оплачены (~$0,18 каждая), но выпуск
# не собрался, а в статусе стояло только `OpenRouterError`: воркер на любой
# ошибке выходил с кодом 1, и HTTP-отказ, отказ модели и битая структура
# были неразличимы. Здесь — только служебные метаданные: ни текста ответа,
# ни сообщения провайдера, ни промпта.
WORKER_FAILURE_EXIT = 3
FAILURE_CODES = frozenset({
    "http_error", "provider_error", "transport_error", "response_too_large",
    "response_invalid", "finish_reason", "content_not_json",
    "structure_invalid", "no_chats", "text_invalid", "prompt_too_large",
    "worker_request_too_large", "worker_pipes", "worker_timeout",
    "worker_failed", "worker_response_invalid", "usage_invalid",
    "unclassified",
    # Любой отказ звена подписки Claude Max (claude_relay.py), уточнение —
    # в `detail`. Отдельный код держит `is_refusal` слепым к нему: отказ
    # подписки идёт в OpenRouter Opus, а не сразу в GLM.
    "subscription_error",
})
_FAILURE_TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,31}\Z")
_FAILURE_DETAIL = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")
_FAILURE_PROVIDER = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._/()-]{0,47}\Z")
_GENERATION_ID = re.compile(r"[A-Za-z0-9_-]{1,96}\Z")
_FAILURE_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,159}\Z")


def _bounded_int(value: Any, low: int, high: int) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if low <= value <= high else None


def _matching(value: Any, pattern: re.Pattern) -> Optional[str]:
    return value if isinstance(value, str) and pattern.match(value) else None


def sanitize_failure(value: Any) -> Optional[Dict[str, Any]]:
    """Закрытый набор полей отказа; всё непрошедшее проверку отбрасывается.

    Значения приходят от провайдера и через границу воркера, поэтому каждое
    поле сверяется с формой, а неизвестные ключи молча выпадают."""
    if not isinstance(value, dict) or value.get("code") not in FAILURE_CODES:
        return None
    checked = {
        "http_status": _bounded_int(value.get("http_status"), 100, 599),
        "finish_reason": _matching(value.get("finish_reason"), _FAILURE_TOKEN),
        "native_finish_reason": _matching(
            value.get("native_finish_reason"), _FAILURE_TOKEN),
        "detail": _matching(value.get("detail"), _FAILURE_DETAIL),
        "provider": _matching(value.get("provider"), _FAILURE_PROVIDER),
        "completion_tokens": _bounded_int(
            value.get("completion_tokens"), 0, 10_000_000),
        "generation_id": _matching(value.get("generation_id"), _GENERATION_ID),
        "model": _matching(value.get("model"), _FAILURE_MODEL),
    }
    failure = {"code": value["code"]}
    failure.update((key, item) for key, item in checked.items() if item is not None)
    return failure


def is_refusal(failure: Optional[Dict[str, Any]]) -> bool:
    """Модель отказалась отвечать (а не упала связь или структура)."""
    return bool(failure) and failure.get("code") == "finish_reason" and (
        failure.get("finish_reason") == "content_filter"
        or failure.get("native_finish_reason") == "refusal")


def failure_label(failure: Optional[Dict[str, Any]]) -> Optional[str]:
    """Короткая стабильная метка для журнала: код и одно уточнение.

    Число токенов и id генерации сюда не входят намеренно: они различаются
    от попытки к попытке, и одинаковые отказы перестали бы схлопываться."""
    if not failure:
        return None
    extra = (failure.get("http_status") or failure.get("finish_reason")
             or failure.get("detail"))
    return f"{failure['code']}:{extra}" if extra else failure["code"]


class OpenRouterError(RuntimeError):
    def __init__(self, message: str, code: str = "unclassified",
                 **facts: Any) -> None:
        super().__init__(message)
        self.failure: Dict[str, Any] = (
            sanitize_failure({**facts, "code": code}) or {"code": "unclassified"})


class DigestText(str):
    """Текст выпуска с обезличенной provider-телеметрией одного вызова."""

    llm_usage: Optional[Dict[str, Any]]
    model: Optional[str]
    fallback_after_refusal: bool
    answer: Optional[Dict[str, Any]]

    def __new__(cls, value: str, llm_usage: Optional[Dict[str, Any]],
                model: Optional[str] = None,
                fallback_after_refusal: bool = False,
                answer: Optional[Dict[str, Any]] = None):
        instance = super().__new__(cls, value)
        instance.llm_usage = llm_usage
        instance.model = model
        instance.fallback_after_refusal = fallback_after_refusal
        instance.answer = answer
        return instance


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Не следовать за 3xx.

    Редирект создаётся новым Request без нашего set_proxy, поэтому поход по
    Location ушёл бы мимо туннеля, а на `http://` унёс бы ещё и bearer-ключ
    открытым текстом. Легитимных редиректов у completions-эндпоинта нет:
    отказ превращается в HTTPError и дальше в OpenRouterError."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _TunnelHTTPSConnection(http.client.HTTPSConnection):
    """TCP идёт на локальный конец форварда, TLS проверяется против openrouter.ai.

    Разделение обязательно: подменить `host` нельзя — по нему же открывается
    сокет, и запрос ушёл бы на openrouter.ai:7893. А проверять сертификат
    против 127.0.0.1 нельзя тем более: тогда любой, кто занял локальный порт,
    получил бы и запрос, и bearer-ключ."""

    def __init__(self, tls_host: str, *, lease=None, **kwargs: Any) -> None:
        super().__init__(TUNNEL_HOST, TUNNEL_PORT, **kwargs)
        self._tls_host = tls_host
        self._lease = lease

    def connect(self) -> None:
        if self._lease is not None:
            require_lease(self._lease)
        sock = socket.create_connection(
            (TUNNEL_HOST, TUNNEL_PORT), self.timeout, self.source_address)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._tls_host)
        if self._lease is not None:
            try:
                require_lease(self._lease)
            except TimeoutError:
                self.close()
                raise

    def send(self, data):
        if self._lease is not None:
            require_lease(self._lease)
            if self.sock is None:
                self.connect()
            require_lease(self._lease)
        return super().send(data)


class _TunnelHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, *, lease=None):
        super().__init__()
        self._lease = lease

    def https_open(self, req):  # noqa: ANN001
        def build(host: str, **kwargs: Any) -> http.client.HTTPSConnection:
            kwargs.pop("context", None)
            return _TunnelHTTPSConnection(
                host.split(":", 1)[0], context=ssl.create_default_context(), lease=self._lease, **kwargs)

        return self.do_open(build, req)


def _utf16_units(value: str) -> int:
    return len(value.encode("utf-16-le")) // 2


def _clean(value: Any, limit: int) -> str:
    """Строка из ответа модели: обрезаем и чистим, но не доверяем длине.

    Обрезка — по границе слова и с «…»: 05.10.2026 описание ссылки
    обрывалось на «CTO Mozi»."""
    if not isinstance(value, str):
        raise OpenRouterError(
            "OpenRouter digest field is not text", "structure_invalid",
            detail="field")
    text = " ".join(value.split())
    if len(text) <= limit:
        return text
    cut = text[:limit - 1]
    space = cut.rfind(" ")
    if space >= limit // 2:
        cut = cut[:space]
    return cut.rstrip(" ,.;:—-") + "…"


# Не больше трёх материалов на тему или ссылку (решение Ивана 05.10.2026):
# выпуск за 05.10 вывалил под одной ссылкой все 37 URL исходного сообщения.
MAX_ITEM_MATERIALS = 3


def _plural_links(count: int) -> str:
    tail = count % 100
    if 11 <= tail <= 14:
        word = "ссылок"
    elif count % 10 == 1:
        word = "ссылка"
    elif 2 <= count % 10 <= 4:
        word = "ссылки"
    else:
        word = "ссылок"
    return f"{count} {word}"


def _material_index(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, str) and value.isascii() and value.isdigit():
        value = int(value)
    return value if isinstance(value, int) and value >= 1 else None


def _selected_materials(
    material_urls: Dict[int, List[str]], refs: List[int], picks: Any,
    default_ref: Optional[int] = None,
) -> tuple[List[str], int, List[int]]:
    """Выбранные моделью материалы и счёт оставшихся.

    Модель видит у сообщения только подписи с номерами i; адрес подставляет
    код. Принимаются лишь номера сообщений из refs этого пункта и
    существующие i — выдуманное молча отбрасывается. Возвращает (выбранные
    URL, сколько прямых ссылок осталось за кадром, у каких сообщений)."""
    allowed = [ref for ref in refs if ref in material_urls]
    chosen: List[str] = []
    if isinstance(picks, list):
        for pick in picks:
            if isinstance(pick, dict):
                number = _ref_number(pick.get("n"))
                index = _material_index(pick.get("i"))
            else:
                number, index = default_ref, _material_index(pick)
            if number not in allowed or index is None:
                continue
            urls = material_urls[number]
            if index <= len(urls) and urls[index - 1] not in chosen:
                chosen.append(urls[index - 1])
            if len(chosen) >= MAX_ITEM_MATERIALS:
                break
    every = list(dict.fromkeys(url for ref in allowed for url in material_urls[ref]))
    hidden = len([url for url in every if url not in chosen])
    return chosen, hidden, allowed


def _hidden_line(hidden: int, holders: List[int],
                 source_ref: Optional[int]) -> List[str]:
    """«+N ссылок — в сообщении» — только когда ссылки ровно в том
    сообщении, куда ведёт «Сообщение»; иначе честно «в исходных»
    (ревью 0.2.22: permalink темы — самый ранний ref, материалы — в другом)."""
    if hidden <= 0:
        return []
    where = ("в сообщении" if source_ref is not None and holders == [source_ref]
             else "в исходных сообщениях")
    return [f"+{_plural_links(hidden)} — {where}"]


def _ref_number(ref: Any) -> Optional[int]:
    """Валидный сквозной номер сообщения из ответа модели."""
    if isinstance(ref, bool):
        return None
    if isinstance(ref, str) and ref.isdigit():
        ref = int(ref)
    return ref if isinstance(ref, int) else None


def _source_links(sources: Dict[int, str], material_urls: Dict[int, List[str]],
                  ref: Any, picks: Any = None) -> List[str]:
    """Прямые ссылки на материалы, затем ссылка на сообщение-источник.

    `isinstance(True, int)` — истина, поэтому bool отсекается явно: `ref: true`
    иначе дал бы ссылку на ПЕРВОЕ сообщение прогона. Строку с цифрами принимаем
    (модели легко отдают "12" вместо 12), всё остальное — не источник."""
    ref = _ref_number(ref)
    if ref is None:
        return []
    urls, hidden, holders = _selected_materials(
        material_urls, [ref], picks, default_ref=ref)
    source = sources.get(ref)
    return _mark_source_link(
        urls, source, _hidden_line(hidden, holders, ref if source else None))


def _topic_links(sources: Dict[int, str], material_urls: Dict[int, List[str]],
                 refs: List[Any], picks: Any = None) -> List[str]:
    """До трёх выбранных материалов и один самый ранний source permalink."""
    numbers: List[int] = []
    source_ref = None
    for ref in refs:
        number = _ref_number(ref)
        if number is None:
            continue
        if number not in numbers:
            numbers.append(number)
        if number in sources and (source_ref is None or number < source_ref):
            source_ref = number
    urls, hidden, holders = _selected_materials(material_urls, numbers, picks)
    return _mark_source_link(
        urls, sources.get(source_ref), _hidden_line(hidden, holders, source_ref))


def _mark_source_link(urls: List[str], source: Optional[str],
                      tail: Optional[List[str]] = None) -> List[str]:
    # 25.09: материал тоже бывает ссылкой в Telegram, включая приватный чат.
    # Только родитель знает происхождение URL; hostname не доказывает source.
    links = list(dict.fromkeys(url for url in urls if url != source))
    links.extend(tail or [])
    if source:
        links.append(f"[Сообщение]({source})")
    return links


def _restore_sender_names(value: Any, names: Dict[str, str]) -> Any:
    if not isinstance(value, str) or not names:
        return value
    return _SENDER_ALIAS.sub(
        lambda match: names.get(match.group(0).lower(), match.group(0)), value)


def _chat_key(title: str) -> str:
    return " ".join("".join(
        char if char.isalnum() else " " for char in title.casefold()).split())


def render_digest(
    parsed: Any,
    sources: Dict[int, str],
    sender_names: Optional[Dict[str, Dict[str, str]]] = None,
    material_urls: Optional[Dict[int, List[str]]] = None,
    layout: Optional[DigestLayout] = None,
    message_texts: Optional[Dict[int, str]] = None,
) -> str:
    """Собрать текст выпуска из структурированного ответа.

    Ссылки подставляет КОД по порядковым номерам: модель их не пишет и
    Telegram-идентификаторов не видит. Номер вне карты источников молча
    отбрасывается — выдуманная моделью ссылка не должна дойти до Ивана.
    Раскладку (шапка, «Главное», порядок и значки чатов, бюджеты, «Ещё»,
    тихие чаты) считает `layout.render_layout` по гайдлайну 06.10.2026."""
    if (not isinstance(parsed, dict) or "chats" not in parsed
            or not set(parsed) <= {"chats", "lead", "demoted_count"}):
        raise OpenRouterError(
            "OpenRouter digest JSON has unexpected fields", "structure_invalid",
            detail="top_fields")
    chats = parsed["chats"]
    if not isinstance(chats, list):
        raise OpenRouterError(
            "OpenRouter digest chats are invalid", "structure_invalid",
            detail="chats")
    if not chats:
        # Пустые списки у каждого чата — ответ («ничего стоящего»), а пустой
        # `chats` — уже не ответ: модель не прошла ни по одному чату.
        raise OpenRouterError("OpenRouter digest has no chats", "no_chats")
    entries: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []
    for chat in chats:
        if not isinstance(chat, dict) or set(chat) - {
                "chat", "topics", "links", "quiet", "more"}:
            raise OpenRouterError(
                "OpenRouter digest chat is invalid", "structure_invalid",
                detail="chat")
        title = _clean(chat.get("chat", ""), 160)
        topics = chat.get("topics") or []
        links = chat.get("links") or []
        if not isinstance(topics, list) or not isinstance(links, list):
            raise OpenRouterError(
                "OpenRouter digest sections are invalid", "structure_invalid",
                detail="sections")
        for topic in topics:
            if not isinstance(topic, dict):
                raise OpenRouterError(
                    "OpenRouter digest topic is invalid", "structure_invalid",
                    detail="topic")
        for row in links:
            if not isinstance(row, dict):
                raise OpenRouterError(
                    "OpenRouter digest link is invalid", "structure_invalid",
                    detail="link")
        key = _chat_key(title)
        if key not in entries:
            order.append(title)
            entries[key] = {"topics": [], "links": [], "more": []}
        merged = entries[key]
        merged["topics"].extend(topics)
        merged["links"].extend(links)
        if isinstance(chat.get("more"), list):
            merged["more"].extend(chat["more"])

    metas = list(layout.chats) if layout is not None else []
    # Сопоставление без учёта регистра, пробелов и знаков: модель любит
    # снимать эмодзи и кавычки из названия, и чат уходил сразу в «💤» и
    # отдельным разделом в конец (ревью 0.2.23). Запись отдаётся одному
    # чату: у двух зафиксированных с одинаковым названием она не дублируется.
    used: set = set()
    pairs = []
    for meta in metas:
        key = _chat_key(meta.title)
        entry = None if key in used else entries.get(key)
        used.add(key)
        pairs.append((meta, entry))
    # Чат, которого нет в настройках, не теряется: в конце со значком по умолчанию.
    for title in order:
        key = _chat_key(title)
        if key not in used and title:
            used.add(key)
            pairs.append((ChatMeta(title), entries[key]))

    names = sender_names or {}
    materials = material_urls or {}
    texts = message_texts or {}

    def restore(value: Any, title: str) -> Any:
        return _restore_sender_names(value, names.get(title, {}))

    def ref_texts(refs: List[Any]) -> List[str]:
        numbers = [_ref_number(ref) for ref in refs]
        return [texts[number] for number in numbers if number in texts]

    def news_link(row: Dict[str, Any]) -> List[str]:
        # Выбранный материал стоит и при наличии permalink: TNN удаляет
        # сообщения через сутки, и ссылка на пост одна не ведёт к статье
        # (задача 235, ревью 0.2.23). Без выбора — один первый материал,
        # только когда поста нет; хвост «+N» ленту не засоряет.
        ref = _ref_number(row.get("ref"))
        if ref is None:
            return []
        picked, _hidden, _holders = _selected_materials(
            materials, [ref], row.get("materials"), default_ref=ref)
        source = sources.get(ref)
        lines = [url for url in picked if url != source]
        if source:
            return lines + [f"[Сообщение]({source})"]
        return lines or list(materials.get(ref, [])[:1])

    demoted = parsed.get("demoted_count")
    demoted = demoted if (isinstance(demoted, int) and not isinstance(demoted, bool)
                          and 0 <= demoted <= 999) else 0

    def render(with_summaries: bool) -> Optional[str]:
        return render_layout(
            pairs,
            digest_date=layout.digest_date if layout is not None else None,
            lead=parsed.get("lead"), demoted_by_model=demoted, clean=_clean,
            topic_links=lambda topic: _topic_links(
                sources, materials,
                topic.get("refs") if isinstance(topic.get("refs"), list) else [],
                topic.get("materials")),
            link_links=lambda row: _source_links(
                sources, materials, row.get("ref"), row.get("materials")),
            news_link=news_link, restore=restore, ref_texts=ref_texts,
            with_summaries=with_summaries,
            rich=layout.rich if layout is not None else False,
            more_link=lambda ref: sources.get(_ref_number(ref)))

    text = render(True)
    if text is None:
        return NOTHING_NOTABLE
    if _utf16_units(text) > VOLUME_SOFT_LIMIT:
        text = render(False) or text
    if _utf16_units(text) <= MAX_DIGEST_CHARS:
        return text
    # Модель может выдать больше, чем помещается в потолок дайджеста.
    # Ронять из-за этого весь выпуск — худший исход, чем отдать начало.
    fitted = fit_by_lines(text, _utf16_units, MAX_DIGEST_CHARS)
    if fitted is None:
        raise OpenRouterError("OpenRouter digest text is invalid", "text_invalid")
    return fitted


def _prompt(chats: List[DigestChat]) -> str:
    try:
        return render_digest_prompt(chats)
    except ValueError as exc:
        raise OpenRouterError(
            "prompt exceeds bounded input size", "prompt_too_large") from exc


def _usage_summary(value: Any) -> Dict[str, Any]:
    usage = value if isinstance(value, dict) else {}
    details = usage.get("completion_tokens_details")
    if not isinstance(details, dict):
        details = {}
    cost_details = usage.get("cost_details")
    if not isinstance(cost_details, dict):
        cost_details = {}

    def tokens(raw: Any) -> Optional[int]:
        return raw if type(raw) is int and raw >= 0 else None

    def cost(raw: Any) -> Optional[float]:
        if (isinstance(raw, bool) or not isinstance(raw, (int, float))):
            return None
        number = float(raw)
        return number if math.isfinite(number) and number >= 0 else None

    return {
        "prompt_tokens": tokens(usage.get("prompt_tokens")),
        "completion_tokens": tokens(usage.get("completion_tokens")),
        "reasoning_tokens": tokens(details.get("reasoning_tokens")),
        "cost": cost(usage.get("cost")),
        "upstream_cost": cost(cost_details.get("upstream_inference_cost")),
    }


def blocking_fetch_response(
    prompt: str, model: str, api_key: str, *, lease=None,
) -> Dict[str, Any]:
    """Запрос к OpenRouter: структура ответа и безопасная usage-сводка."""
    provider: Dict[str, Any] = {
        "zdr": True,
        "data_collection": "deny",
    }
    if model == FALLBACK_MODEL:
        provider.update(only=list(FALLBACK_PROVIDERS), require_parameters=True)
    payload = {
        "model": model,
        "provider": provider,
        "messages": [
            {"role": "system", "content": "You summarize only the supplied selected-groups text."},
            {"role": "user", "content": prompt},
        ],
        # Выпуск стал длиннее одного сообщения Telegram: 16 384 токена
        # адаптивное мышление Opus съедало почти целиком.
        "max_tokens": 32_768,
        "response_format": {"type": "json_object"},
    }
    # Opus 5.5 принимает только default sampling. Остальные маршруты сохраняют
    # прежний детерминированный режим, чтобы миграция не меняла их выпуск.
    if model != OPUS_55_MODEL:
        payload["temperature"] = 0
    request_body = canonical_json_bytes(payload)
    request = urllib.request.Request(
        OPENROUTER_URL,
        data=request_body,
        method="POST",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "sunny-personal-chats/0.2",
            "HTTP-Referer": "https://github.com/ivankozlov/sunny-umbrel-app-store",
            "X-Title": "Sunny Personal Chats",
        },
    )
    opener = urllib.request.build_opener(
        _TunnelHTTPSHandler(lease=lease), _RefuseRedirects())
    try:
        if lease is not None:
            require_lease(lease)
        with opener.open(request, timeout=HTTP_TIMEOUT_S) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        # Раньше URLError: HTTPError — его подкласс. Код ответа и имя
        # провайдера — служебные; тело ошибки (message, metadata.raw) может
        # пересказывать запрос и наружу не уходит.
        raise OpenRouterError(
            "OpenRouter returned an HTTP error", "http_error",
            http_status=exc.code, provider=_http_error_provider(exc)) from None
    except (urllib.error.URLError, TimeoutError, http.client.HTTPException,
            OSError) as exc:
        # http.client.HTTPException и OSError тоже: упавший ssh-туннель рвёт
        # соединение как RemoteDisconnected/ConnectionReset, а это не URLError —
        # без них отказ канала улетал бы наружу необёрнутым и попадал в статус
        # чужим типом вместо OpenRouterError.
        raise OpenRouterError(
            f"OpenRouter transport failed: {type(exc).__name__}",
            "transport_error", detail=type(exc).__name__) from None
    if len(raw) > MAX_RESPONSE_BYTES:
        raise OpenRouterError(
            "OpenRouter response exceeds size limit", "response_too_large")
    try:
        body: Dict[str, Any] = json.loads(raw.decode("utf-8"))
        if not isinstance(body, dict):
            raise TypeError
    except (TypeError, ValueError, UnicodeDecodeError):
        raise OpenRouterError(
            "OpenRouter response shape is invalid", "response_invalid") from None
    facts = _response_facts(body)
    error = body.get("error")
    if isinstance(error, dict) and "choices" not in body:
        raise OpenRouterError(
            "OpenRouter returned an error body", "provider_error",
            http_status=error.get("code"),
            provider=_error_provider(error), **facts)
    try:
        choice = body["choices"][0]
        finish_reason = choice.get("finish_reason")
        if finish_reason != "stop":
            raise OpenRouterError(
                "OpenRouter response did not finish cleanly", "finish_reason",
                finish_reason=finish_reason,
                native_finish_reason=choice.get("native_finish_reason"),
                **facts)
        content = choice["message"]["content"]
        if not isinstance(content, str):
            raise TypeError
    except OpenRouterError:
        raise
    except (KeyError, IndexError, TypeError, AttributeError):
        raise OpenRouterError(
            "OpenRouter response shape is invalid", "response_invalid",
            **facts) from None
    parsed, recovered = _parse_answer_json(content)
    if parsed is _NOT_JSON:
        raise OpenRouterError(
            "OpenRouter answer is not JSON", "content_not_json", **facts)
    usage = _usage_summary(body.get("usage"))
    meta: Dict[str, Any] = {key: facts[key] for key in ("generation_id", "provider")
                            if key in facts}
    if recovered:
        meta["recovered"] = True
    return {"answer": parsed, "usage": usage, "meta": meta}


_NOT_JSON = object()
_FENCE = re.compile(r"\A```[A-Za-z0-9_-]*[ \t]*\n(?P<body>.*?)\n?```[ \t]*\Z", re.DOTALL)


def _parse_answer_json(content: str) -> tuple[Any, bool]:
    """JSON ответа модели — строго, затем без обёртки, затем по фигурным скобкам.

    05.10.2026 Opus 5.5 ответил 5020 токенами, которые не разобрались как
    JSON (`content_not_json`): `response_format: json_object` у моделей
    Anthropic — просьба, а не гарантия, и ответ бывает обёрнут в markdown-блок
    или окружён фразой. Попытка оплачена и сдвигала выпуск на тик. Здесь
    только извлечение: структуру дальше проверяет `render_digest` так же
    строго, и мусор по-прежнему отбраковывается."""
    try:
        return json.loads(content), False
    except ValueError:
        pass
    stripped = content.strip()
    fenced = _FENCE.match(stripped)
    candidates = [fenced.group("body")] if fenced else []
    start, end = stripped.find("{"), stripped.rfind("}")
    if 0 <= start < end:
        candidates.append(stripped[start:end + 1])
    for candidate in candidates:
        try:
            return json.loads(candidate), True
        except ValueError:
            continue
    return _NOT_JSON, False


def _response_facts(body: Dict[str, Any]) -> Dict[str, Any]:
    """id генерации, провайдер и число выходных токенов — без содержимого.

    По id генерации владелец ключа найдёт запрос в OpenRouter, а число
    токенов отличает отказ модели (единицы) от обрезанного выпуска."""
    usage = body.get("usage")
    failure = sanitize_failure({
        "code": "unclassified",
        "generation_id": body.get("id"),
        "provider": body.get("provider"),
        "completion_tokens": (
            usage.get("completion_tokens") if isinstance(usage, dict) else None),
    }) or {}
    failure.pop("code", None)
    return failure


def _error_provider(error: Dict[str, Any]) -> Optional[str]:
    metadata = error.get("metadata")
    if not isinstance(metadata, dict):
        return None
    return _matching(metadata.get("provider_name"), _FAILURE_PROVIDER)


def _http_error_provider(exc: urllib.error.HTTPError) -> Optional[str]:
    try:
        raw = exc.read(16 * 1024)
        body = json.loads(raw.decode("utf-8"))
        error = body.get("error") if isinstance(body, dict) else None
        return _error_provider(error) if isinstance(error, dict) else None
    except Exception:
        return None
    finally:
        try:
            exc.close()
        except Exception:
            pass


def _worker_failure(raw: bytes) -> Dict[str, Any]:
    """Классифицированный отказ, который воркер отдал вместо ответа."""
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        value = None
    failure = (sanitize_failure(value.get("failure"))
               if isinstance(value, dict) and set(value) == {"failure"} else None)
    return failure or {"code": "worker_response_invalid"}


def blocking_fetch_answer(prompt: str, model: str, api_key: str) -> Any:
    """Совместимый helper: вернуть только структуру ответа модели."""
    return blocking_fetch_response(prompt, model, api_key)["answer"]


def _render_and_validate(parsed: Any, chats: List[DigestChat],
                         layout: Optional[DigestLayout] = None) -> str:
    digest = render_digest(
        parsed, digest_sources(chats), digest_sender_names(chats),
        digest_material_urls(chats), layout, digest_message_texts(chats))
    try:
        validate_digest_text(digest, allow_empty=False)
    except ValueError as exc:
        raise OpenRouterError(
            "OpenRouter digest text is invalid", "text_invalid") from exc
    return digest


def render_digest_batches(batches, layout: DigestLayout) -> str:
    """Render once, keeping each model answer's reference and alias scope."""
    merged = {"chats": [], "lead": [], "demoted_count": 0}
    sources, materials, texts = {}, {}, {}
    offset = 0
    for batch_number, (chats, answer) in enumerate(batches, start=1):
        if answer is None:
            raise OpenRouterError("model batch has no structured answer", "structure_invalid")
        names = digest_sender_names(chats)
        batch_texts = digest_message_texts(chats)

        def ref(value):
            number = _ref_number(value)
            return offset + number if number in batch_texts else None

        def topic_id(value):
            return f"{batch_number}:{value}" if isinstance(value, str) and value else None

        for row in answer["chats"]:
            aliases = names.get(_clean(row.get("chat", ""), 160), {})
            combined = {"chat": row.get("chat"), "topics": [], "links": [], "more": []}
            for key, text_fields in (("topics", ("title", "summary")),
                                     ("links", ("title", "note")), ("more", ("text",))):
                entries = row.get(key)
                if not isinstance(entries, list):
                    continue
                for item in entries:
                    if not isinstance(item, dict):
                        combined[key].append(_restore_sender_names(item, aliases))
                        continue
                    item = dict(item)
                    for field in text_fields:
                        if field in item:
                            item[field] = _restore_sender_names(item[field], aliases)
                    if key == "topics":
                        item["id"] = topic_id(item.get("id"))
                        if isinstance(item.get("refs"), list):
                            item["refs"] = [ref(value) for value in item["refs"]]
                    else:
                        item["ref"] = ref(item.get("ref"))
                    if isinstance(item.get("materials"), list):
                        item["materials"] = [
                            {**pick, "n": ref(pick.get("n"))} if isinstance(pick, dict) else pick
                            for pick in item["materials"]
                        ]
                    combined[key].append(item)
            merged["chats"].append(combined)
        lead = answer.get("lead")
        if isinstance(lead, list):
            merged["lead"].extend({**entry, "topic_id": topic_id(entry.get("topic_id"))}
                                  for entry in lead if isinstance(entry, dict))
        demoted = answer.get("demoted_count")
        if type(demoted) is int and 0 <= demoted <= 999:
            merged["demoted_count"] = min(999, merged["demoted_count"] + demoted)
        sources.update({offset + key: value for key, value in digest_sources(chats).items()})
        materials.update({offset + key: value
                          for key, value in digest_material_urls(chats).items()})
        texts.update({offset + key: value for key, value in batch_texts.items()})
        offset += len(batch_texts)
    return render_digest(merged, sources, material_urls=materials,
                         message_texts=texts, layout=layout)


def _blocking_digest(chats: List[DigestChat], model: str, api_key: str) -> str:
    """Синхронный путь целиком — им пользуются тесты контракта запроса."""
    return _render_and_validate(
        blocking_fetch_answer(_prompt(chats), model, api_key), chats)


async def _terminate_worker_inner(process: Any) -> None:
    try:
        process.terminate()
    except ProcessLookupError:
        await process.wait()
        return
    try:
        await asyncio.wait_for(
            process.wait(), timeout=WORKER_TERMINATE_GRACE_S)
    except (asyncio.TimeoutError, ProcessLookupError):
        try:
            process.kill()
        except ProcessLookupError:
            pass
        await process.wait()


async def _cleanup_failed_worker(
    process: Any, exchange: asyncio.Task[Any],
) -> None:
    try:
        await _terminate_worker_inner(process)
    finally:
        if not exchange.done():
            exchange.cancel()
        try:
            await exchange
        except BaseException:
            pass


async def _bounded_worker_exchange(process: Any, request: bytes) -> bytes:
    if process.stdin is None or process.stdout is None:
        raise OpenRouterError(
            "OpenRouter worker pipes are unavailable", "worker_pipes")
    process.stdin.write(request)
    await process.stdin.drain()
    process.stdin.close()
    try:
        await process.stdin.wait_closed()
    except (AttributeError, BrokenPipeError, ConnectionResetError):
        pass
    chunks = []
    size = 0
    while True:
        chunk = await process.stdout.read(min(8192, MAX_RESPONSE_BYTES + 1 - size))
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
        if size > MAX_RESPONSE_BYTES:
            raise OpenRouterError(
                "OpenRouter worker response exceeds size limit",
                "response_too_large")
    await process.wait()
    return b"".join(chunks)


async def create_digest(
    chats: List[DigestChat], model: str, api_key: str, revoked: asyncio.Event,
    before_fallback: Optional[Callable[[], Awaitable[None]]] = None,
    layout: Optional[DigestLayout] = None,
) -> str:
    if not chats or not any(chat.messages for chat in chats):
        return ""
    if revoked.is_set():
        raise asyncio.CancelledError
    prompt = _prompt(chats)
    try:
        return await _attempt_digest(chats, prompt, model, api_key, revoked, layout)
    except OpenRouterError as exc:
        # Только отказ модели: сбой связи, структуры или таймаут второй
        # моделью не лечится и должен остаться виден как есть.
        if model == FALLBACK_MODEL or not is_refusal(exc.failure):
            raise
    if revoked.is_set():
        raise asyncio.CancelledError
    # Запасной вызов — отдельная внешняя операция к другому получателю:
    # согласие, набор чатов и окно приёмника проверяются заново, как перед
    # каждым вызовом Telegram (ревью 03.10.2026). Пока думал Opus, срок
    # согласия мог истечь, а одного флага revoked для этого мало.
    if before_fallback is not None:
        await before_fallback()
    digest = await _attempt_digest(
        chats, prompt, FALLBACK_MODEL, api_key, revoked, layout)
    return DigestText(str(digest), getattr(digest, "llm_usage", None),
                      model=FALLBACK_MODEL, fallback_after_refusal=True,
                      answer=getattr(digest, "answer", None))


async def _attempt_digest(chats: List[DigestChat], prompt: str, model: str,
                          api_key: str, revoked: asyncio.Event,
                          layout: Optional[DigestLayout] = None) -> str:
    """Один вызов модели в killable воркере; отказ несёт её id."""
    try:
        return await _attempt_digest_inner(
            chats, prompt, model, api_key, revoked, layout)
    except OpenRouterError as exc:
        exc.failure = sanitize_failure({**exc.failure, "model": model}) or exc.failure
        raise


async def _attempt_digest_inner(chats: List[DigestChat], prompt: str,
                                model: str, api_key: str,
                                revoked: asyncio.Event,
                                layout: Optional[DigestLayout] = None) -> str:
    request = canonical_json_bytes({
        "schema": WORKER_SCHEMA,
        "prompt": prompt,
        "model": model,
        "api_key": api_key,
    }) + b"\n"
    if len(request) > MAX_WORKER_REQUEST_BYTES:
        raise OpenRouterError(
            "OpenRouter worker request exceeds size limit",
            "worker_request_too_large")
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "sunny_digest.openrouter_worker",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    exchange = asyncio.create_task(_bounded_worker_exchange(process, request))
    cancelled = asyncio.create_task(revoked.wait())
    try:
        done, _ = await asyncio.wait(
            (exchange, cancelled), timeout=WORKER_TIMEOUT_S,
            return_when=asyncio.FIRST_COMPLETED,
        )
        if cancelled in done and revoked.is_set():
            raise asyncio.CancelledError
        if exchange not in done:
            raise OpenRouterError("OpenRouter worker timed out", "worker_timeout")
        raw = exchange.result()
        if process.returncode == WORKER_FAILURE_EXIT:
            raise OpenRouterError(
                "OpenRouter request failed", **_worker_failure(raw))
        if process.returncode != 0:
            raise OpenRouterError("OpenRouter worker failed", "worker_failed")
    except BaseException:
        # Reset can signal revocation and cancel this task almost together.
        # Repeated cancellation must not strand a worker containing the API key
        # and raw chat prompt, so TERM/KILL/reap lives in a shielded task.
        cleanup = asyncio.create_task(_cleanup_failed_worker(process, exchange))
        cleanup_cancelled = False
        while not cleanup.done():
            try:
                await asyncio.shield(cleanup)
            except asyncio.CancelledError:
                cleanup_cancelled = True
        cleanup.result()
        if cleanup_cancelled:
            raise asyncio.CancelledError
        raise
    finally:
        cancelled.cancel()
        await asyncio.gather(cancelled, return_exceptions=True)
    try:
        response = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise OpenRouterError(
            "OpenRouter worker response is invalid",
            "worker_response_invalid") from None
    if (not isinstance(response, dict) or "answer" not in response
            or not set(response) <= {"answer", "usage", "meta"}):
        raise OpenRouterError(
            "OpenRouter worker response is invalid", "worker_response_invalid")
    # Сборка текста и подстановка ссылок — здесь, а не в воркере: только у
    # родителя есть карта «номер → сообщение», и она никуда не уезжает.
    try:
        try:
            digest = _render_and_validate(response["answer"], chats, layout)
            meta = response.get("meta")
            if (digest == NOTHING_NOTABLE and isinstance(meta, dict)
                    and meta.get("recovered") is True):
                # Ревью 0.2.21 (05.10.2026): «пустой валидный результат —
                # худший отказ». Проза вокруг скелета с пустыми разделами
                # («не могу пересказать… {"chats":[…]}») не должна молча стать
                # тихим днём; чистый пустой ответ без обёртки по-прежнему законен.
                raise OpenRouterError(
                    "OpenRouter answer is an empty skeleton inside prose",
                    "content_not_json", detail="empty_recovered")
        except OpenRouterError:
            raise
        except Exception:
            # Ответ модели произволен: `"²".isdigit()` истинно, а `int("²")`
            # падает ValueError (ревью 02.10.2026). Любой сбой сборки — это
            # отбракованный оплаченный ответ, и классифицироваться он обязан
            # так же, иначе статус снова покажет голый тип без id генерации.
            raise OpenRouterError(
                "OpenRouter digest could not be rendered", "structure_invalid",
                detail="render_error") from None
    except OpenRouterError as exc:
        # Отказ проверки структуры — уже после оплаченного ответа модели:
        # id генерации и число токенов нужны, чтобы найти его у провайдера.
        meta = response.get("meta")
        usage = response.get("usage")
        exc.failure = sanitize_failure({
            **(meta if isinstance(meta, dict) else {}),
            "completion_tokens": (usage.get("completion_tokens")
                                  if isinstance(usage, dict) else None),
            **exc.failure,
        }) or exc.failure
        raise
    if "usage" not in response:
        return DigestText(digest, None, answer=response["answer"])
    try:
        usage = validate_llm_usage(response["usage"])
    except ValueError as exc:
        raise OpenRouterError(
            "OpenRouter worker usage is invalid", "usage_invalid") from exc
    return DigestText(digest, usage, answer=response["answer"])

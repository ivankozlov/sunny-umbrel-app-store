from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import unittest
from contextlib import contextmanager, nullcontext
from pathlib import Path
from unittest.mock import patch

from sunny_digest.claude_relay import (
    READY_SCHEMA, REQUEST_SCHEMA, RESULT_SCHEMA, SUBSCRIPTION_MODEL, fetch_subscription,
)
from sunny_digest.job_contracts import MAX_IPC_BYTES, validate_result
from sunny_digest.model_collector import fetch_job
from sunny_digest.openrouter import OpenRouterError
from tests.test_job_contracts import subscription_job


READY = json.dumps({"schema": READY_SCHEMA})
ANSWER = {"chats": [{"chat": "Синтетический чат", "topics": []}]}
MARKER = "PRIVATE-RELAY-MARKER"

# Фейковый ssh: офлайн-копия релея DO по протоколу chats-claude-v1. Пишет в
# журнал argv, pid, пришли ли байты до ready, строку запроса и был ли EOF stdin
# до итоговой строки.
FAKE_RELAY = r'''
import json, os, select, sys, time
with open(os.environ["FAKE_RELAY"]) as stream:
    config = json.load(stream)
record = {"argv": sys.argv[1:], "pid": os.getpid(), "early": None,
          "request": None, "eof_before_result": None}
def save():
    # Тест отмены читает журнал, пока фейковый ssh ещё работает.
    tmp = config["log"] + ".tmp"
    with open(tmp, "w") as stream:
        json.dump(record, stream)
    os.replace(tmp, config["log"])
save()
time.sleep(0.15)
record["early"] = bool(select.select([0], [], [], 0)[0])
save()
first = config.get("first", json.dumps({"schema": "sunny.chats-claude.ready.v1"}))
if first is None:
    sys.exit(255)
if first == "silent":
    time.sleep(60)
os.write(1, first.encode() + b"\n")
if "ready" not in first:
    time.sleep(0.3)
    record["after_refusal"] = (
        os.read(0, 65536).decode() if select.select([0], [], [], 0)[0] else "")
    save()
    sys.exit(0)
data = b""
while not data.endswith(b"\n"):
    chunk = os.read(0, 65536)
    if not chunk:
        break
    data += chunk
record["request"] = data.decode("utf-8")
save()
readable = select.select([0], [], [], 0.15)[0]
record["eof_before_result"] = bool(readable) and os.read(0, 1) == b""
save()
result = config.get("result")
if result == "hang":
    time.sleep(60)
elif result == "oversize":
    os.write(1, b'{"schema":"sunny.chats-claude.result.v1","ok":true,"text":"'
             + b"x" * (600 * 1024) + b'"}\n')
elif result != "eof":
    os.write(1, result.encode() + b"\n")
sys.exit(0)
'''


def success(text=None, usage=None, finish_reason="stop"):
    return json.dumps({
        "schema": RESULT_SCHEMA, "ok": True, "finish_reason": finish_reason,
        "text": json.dumps(ANSWER, ensure_ascii=False) if text is None else text,
        "usage": {"prompt_tokens": 100, "completion_tokens": 20} if usage is None else usage,
    }, ensure_ascii=False)


def refusal(code):
    return json.dumps({"schema": RESULT_SCHEMA, "ok": False, "code": code})


# Linux ограничивает каждую строку argv и env при exec 32 страницами
# (MAX_ARG_STRLEN, 128 КиБ с завершающим нулём), macOS — нет. 22.12.2026 ответ
# больше 256 КиБ в env фейкового релея прошёл на Mac и уронил release gate GHCR
# 0.3.7 на обеих Linux-платформах с E2BIG. Проверка здесь ловит то же на Mac.
LINUX_MAX_ARG_STRLEN = 32 * 4096


def assert_exec_strings_fit_linux(argv, env):
    strings = [*argv, *(f"{key}={value}" for key, value in env.items())]
    too_long = [len(os.fsencode(item)) + 1 for item in strings
                if len(os.fsencode(item)) + 1 > LINUX_MAX_ARG_STRLEN]
    if too_long:
        raise AssertionError(f"exec string exceeds Linux MAX_ARG_STRLEN: {too_long}")


class FakeRelay:
    def __init__(self, test, **config):
        directory = tempfile.TemporaryDirectory()
        test.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.log = self.root / "relay.json"
        self.config = {"log": str(self.log), "result": success(), **config}
        self.process = None
        self.verify = None

    def record(self):
        return json.loads(self.log.read_text()) if self.log.exists() else {}

    @contextmanager
    def running(self):
        spawn = asyncio.create_subprocess_exec

        async def fake(program, *args, **kwargs):
            if program != "ssh":
                raise AssertionError("relay must spawn ssh")
            # Конфиг с ответом релея — файлом: ответ бывает больше 128 КиБ.
            config = self.root / "relay-config.json"
            config.write_text(json.dumps(self.config))
            env = {**os.environ, "FAKE_RELAY": str(config)}
            argv = (sys.executable, "-B", "-c", FAKE_RELAY, *args)
            assert_exec_strings_fit_linux(argv, env)
            self.process = await spawn(*argv, env=env, **kwargs)
            return self.process

        with patch("sunny_digest.claude_relay.asyncio.create_subprocess_exec",
                   side_effect=fake), \
                patch("sunny_digest.claude_relay.verify_native_child") as verify:
            self.verify = verify
            yield self

    async def fetch(self, job=None):
        job = job or subscription_job()
        with self.running():
            return await fetch_subscription(
                job, self.root / "identity", self.root / "known_hosts")

    async def failure(self, job=None):
        with self.running():
            try:
                await fetch_subscription(
                    job or subscription_job(), self.root / "identity",
                    self.root / "known_hosts")
            except OpenRouterError as exc:
                return exc
        raise AssertionError("relay call did not fail")


class TestBugSubscriptionRelay20261221(unittest.IsolatedAsyncioTestCase):
    """Клиент релея подписки Claude Max на DO (Umbrel 0.3.7).

    Решение Ивана 21.12.2026: порция Чатов идёт по подписке через
    forced-command релей `sunny-chats-claude`. Канал без форвардов и без
    ключа OpenRouter, промпт уходит только после `ready` и свежей проверки
    lease, stdin открыт до ответа (EOF на DO — отмена), а любой сбой —
    закрытый код без текста ответа."""

    async def test_exact_argv_has_no_forwarding_and_no_openrouter_key(self):
        relay = FakeRelay(self)
        job = subscription_job()
        await relay.fetch(job)
        argv = relay.record()["argv"]
        self.assertEqual(argv, [
            "-F", "/dev/null", "-T",
            "-i", str(relay.root / "identity"),
            "-p", "22",
            "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={relay.root / 'known_hosts'}",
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
            "-o", "ConnectTimeout=15",
            "sunny-chats-claude@receiver.example",
            "chats-claude-v1",
        ])
        for flag in ("-L", "-R", "-D", "-N", "-W", "-J"):
            self.assertNotIn(flag, argv)
        request = relay.record()["request"]
        self.assertTrue(request.endswith("\n"))
        self.assertEqual(json.loads(request),
                         {"schema": REQUEST_SCHEMA, "prompt": job["prompt"]})
        for sent in (json.dumps(argv), request):
            self.assertNotIn("api_key", sent)
            self.assertNotIn("synthetic-model-key", sent)
        relay.verify.assert_called_once_with(relay.process.pid)

    async def test_prompt_waits_for_ready_and_stdin_stays_open_until_result(self):
        relay = FakeRelay(self)
        response = await relay.fetch()
        record = relay.record()
        self.assertIs(record["early"], False, "bytes reached the relay before ready")
        self.assertIs(record["eof_before_result"], False,
                      "stdin was closed before the result line")
        self.assertEqual(response, {
            "answer": ANSWER,
            "usage": {"prompt_tokens": 100, "completion_tokens": 20,
                      "reasoning_tokens": None, "cost": None, "upstream_cost": None},
            "meta": {}})
        self.assertIsNotNone(relay.process.returncode, "ssh child was not reaped")

    async def test_first_line_refusal_keeps_detail_and_never_sends_the_prompt(self):
        for code in ("disabled", "busy", "daily_limit", "bad_request"):
            with self.subTest(code=code):
                relay = FakeRelay(self, first=refusal(code))
                exc = await relay.failure()
                self.assertEqual(exc.failure,
                                 {"code": "subscription_error", "detail": code})
                record = relay.record()
                self.assertIsNone(record["request"])
                self.assertFalse(record.get("after_refusal"))
                self.assertIsNotNone(relay.process.returncode)

    async def test_result_failures_map_to_closed_details_without_text(self):
        cases = {
            success(text=MARKER * 10, finish_reason="length"): "length",
            refusal("refusal"): "refusal",
            refusal("quota"): "quota",
            refusal("timeout"): "timeout",
            refusal("surprise_from_newer_relay"): "unclassified",
            success(text=f"not json {MARKER}"): "content_not_json",
        }
        for line, detail in cases.items():
            with self.subTest(detail=detail):
                exc = await FakeRelay(self, result=line).failure()
                self.assertEqual(exc.failure,
                                 {"code": "subscription_error", "detail": detail})
                for shown in (str(exc), repr(exc.args), json.dumps(exc.failure)):
                    self.assertNotIn(MARKER, shown)
                    self.assertNotIn("surprise", shown)

    async def test_oversized_result_is_response_too_large(self):
        for config in ({"result": "oversize"},
                       {"result": success(text="x" * (256 * 1024 + 1))}):
            with self.subTest(result=config["result"][:16]):
                exc = await FakeRelay(self, **config).failure()
                self.assertEqual(exc.failure, {"code": "response_too_large"})

    async def test_broken_exchanges_are_transport_failures(self):
        cases = {
            "ssh exits without a line": {"first": None},
            "first line is not a protocol line": {"first": "Welcome to Ubuntu"},
            "first line is a success": {"first": success()},
            "relay exits after ready": {"result": "eof"},
            "result has an extra field": {"result": json.dumps({
                "schema": RESULT_SCHEMA, "ok": False, "code": "busy", "text": MARKER})},
            "result has a foreign schema": {"result": success().replace(
                RESULT_SCHEMA, "sunny.chats-claude.result.v9")},
            "result is not JSON": {"result": MARKER},
        }
        for name, config in cases.items():
            with self.subTest(name):
                exc = await FakeRelay(self, **config).failure()
                self.assertEqual(exc.failure,
                                 {"code": "subscription_error", "detail": "transport"})
                self.assertNotIn(MARKER, str(exc))

    async def test_missing_ready_is_bounded(self):
        relay = FakeRelay(self, first="silent")
        with patch("sunny_digest.claude_relay.READY_TIMEOUT_S", 0.5):
            exc = await asyncio.wait_for(relay.failure(), 10)
        self.assertEqual(exc.failure, {"code": "subscription_error", "detail": "transport"})
        self.assertIsNone(relay.record()["request"])
        self.assertIsNotNone(relay.process.returncode)

    async def test_usage_is_reduced_to_the_five_ledger_keys(self):
        cases = (
            ({"prompt_tokens": 7, "completion_tokens": 3, "cached_tokens": 5},
             (7, 3)),
            ({}, (None, None)),
            ({"prompt_tokens": -1, "completion_tokens": True}, (None, None)),
        )
        for usage, (prompt_tokens, completion_tokens) in cases:
            with self.subTest(usage=usage):
                response = await FakeRelay(self, result=success(usage=usage)).fetch()
                self.assertEqual(response["usage"], {
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "reasoning_tokens": None, "cost": None, "upstream_cost": None})

    async def test_wrapped_answer_is_recovered_and_marked(self):
        text = "```json\n" + json.dumps(ANSWER, ensure_ascii=False) + "\n```"
        response = await FakeRelay(self, result=success(text=text)).fetch()
        self.assertEqual(response["answer"], ANSWER)
        self.assertEqual(response["meta"], {"recovered": True})

    async def test_job_timeout_kills_the_relay(self):
        relay = FakeRelay(self, result="hang")
        job = subscription_job()
        job["timeout_s"] = 1
        exc = await asyncio.wait_for(relay.failure(job), 10)
        self.assertEqual(exc.failure, {"code": "subscription_error", "detail": "timeout"})
        self.assertIsNotNone(relay.process.returncode)

    async def test_cancel_kills_and_reaps_ssh(self):
        relay = FakeRelay(self, result="hang")
        with relay.running():
            task = asyncio.create_task(fetch_subscription(
                subscription_job(), relay.root / "identity", relay.root / "known_hosts"))
            for _ in range(200):
                if relay.record().get("request"):
                    break
                await asyncio.sleep(.02)
            self.assertTrue(relay.record().get("request"))
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertIsNotNone(relay.process.returncode, "ssh child was not reaped")
        with self.assertRaises(ProcessLookupError):
            os.kill(relay.record()["pid"], 0)

    async def test_failed_native_child_check_sends_nothing(self):
        relay = FakeRelay(self)
        with relay.running():
            relay.verify.side_effect = RuntimeError("core dumps enabled")
            with self.assertRaisesRegex(RuntimeError, "core dumps"):
                await fetch_subscription(subscription_job(), relay.root / "identity",
                                         relay.root / "known_hosts")
        self.assertIsNone(relay.record().get("request"))
        self.assertIsNotNone(relay.process.returncode)


class TestBugSubscriptionCollector20261221(unittest.IsolatedAsyncioTestCase):
    """Роль collector ведёт job подписки в релей, а не в OpenRouter.

    Ветка по `job.model` внутри тех же secret_files: ни туннеля sunny-openrouter,
    ни HTTP-воркера, ни ключа OpenRouter; ответ и отказ — прежней формы."""

    def secret_files(self, relay):
        return patch("sunny_digest.model_collector.secret_files", return_value=nullcontext({
            "identity": relay.root / "identity", "known_hosts": relay.root / "known_hosts"}))

    async def test_subscription_job_uses_the_relay_only(self):
        relay = FakeRelay(self)
        job = subscription_job()
        with self.secret_files(relay), relay.running(), \
                patch("sunny_digest.model_collector.OpenRouterTunnel") as tunnel:
            result = await fetch_job(job, None)
        tunnel.assert_not_called()
        self.assertEqual(result["outcome"], "ok", result)
        self.assertEqual(result["model"], SUBSCRIPTION_MODEL)
        self.assertEqual(result["response"]["answer"], ANSWER)
        self.assertEqual(validate_result(result), result)
        self.assertEqual(relay.record()["argv"][-2:],
                         ["sunny-chats-claude@receiver.example", "chats-claude-v1"])

    async def test_relay_failure_is_a_classified_result(self):
        relay = FakeRelay(self, first=refusal("daily_limit"))
        with self.secret_files(relay), relay.running(), \
                patch("sunny_digest.model_collector.OpenRouterTunnel") as tunnel:
            result = await fetch_job(subscription_job(), None)
        tunnel.assert_not_called()
        self.assertEqual(result["outcome"], "error")
        self.assertEqual(result["failure"],
                         {"code": "subscription_error", "detail": "daily_limit"})
        self.assertEqual(validate_result(result), result)

    def test_relay_response_limit_matches_the_ipc_limit(self):
        from sunny_digest.claude_relay import MAX_RELAY_RESPONSE_BYTES
        self.assertEqual(MAX_RELAY_RESPONSE_BYTES, MAX_IPC_BYTES)


if __name__ == "__main__":
    unittest.main()

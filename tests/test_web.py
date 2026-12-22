from __future__ import annotations

import base64
import http.client
import re
import threading
import unittest
from urllib.parse import urlencode

from sunny_digest.web import AppServer, Handler, _layout, render_status


def status(phase="fresh"):
    value = {
        "phase": phase,
        "configured": phase != "fresh",
        "chat_locked": phase == "chat_locked",
        "consent_active": phase not in ("fresh", "unavailable"),
        "pending_digest_upload": False,
        "pending_monitor_upload": False,
        "source_id": None,
        "chats": [],
        "monitoring_phase": "not_selected",
        "activation_required": False,
        "monitoring_active": False,
        "upload_public_key": None,
        "upload_key_fingerprint": None,
        "model": None,
        "upload_target": None,
        "consent_expires_at": None,
        "phone_masked": None,
        "dialogs": [],
        "selection_id": None,
        "last_result": None,
        "last_error_type": None,
        "revocation_required": False,
        "vpn_configured": phase != "fresh",
        "vpn_ready": phase != "fresh",
        "vpn_migration_required": False,
        "vpn_repairing": False,
        "vpn_repair_state": "idle",
        "vpn_repair_attempted": 0,
        "vpn_repair_error_type": None,
        "failed_chat_count": 0,
    }
    if phase == "chat_locked":
        value.update({
            "source_id": "12345678-1234-4678-9234-567812345678",
            "chats": [
                {"chat_id": -100124, "title": "Pilot A", "kind": "channel"},
                {"chat_id": -100123, "title": "Pilot B", "kind": "channel"},
            ],
            "monitoring_phase": "activation_required",
            "activation_required": True,
            "upload_public_key": "ssh-ed25519 AAAApublic",
            "upload_key_fingerprint": "SHA256:public",
            "model": "anthropic/example",
            "upload_target": "root@receiver.example:22",
            "consent_expires_at": "2026-08-05T00:00:00Z",
        })
    return value


class FakeIPC:
    def __init__(self, phase="fresh"):
        self.value = status(phase)
        self.calls = []

    def request(self, command, data=None):
        self.calls.append((command, data))
        return dict(self.value)


class WebTests(unittest.TestCase):
    def setUp(self):
        self.ipc = FakeIPC()
        self.server = AppServer(
            ("127.0.0.1", 0), Handler, ipc=self.ipc,
            username="sunny", password="app-password",
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]
        credentials = base64.b64encode(b"sunny:app-password").decode("ascii")
        self.auth = {"Authorization": f"Basic {credentials}"}

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def request(self, method, path="/", *, headers=None, body=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            raw = response.read()
            return response, raw
        finally:
            connection.close()

    def test_health_is_generic_but_ui_requires_second_auth(self):
        health, body = self.request("GET", "/healthz")
        self.assertEqual(health.status, 200)
        self.assertEqual(body, b"ok\n")
        denied, _ = self.request("GET")
        self.assertEqual(denied.status, 401)
        accepted, page = self.request("GET", headers=self.auth)
        self.assertEqual(accepted.status, 200)
        self.assertIn(b"Sunny Personal Chats", page)
        self.assertEqual(self.ipc.calls, [("status", None)])

    def test_setup_secrets_are_not_reflected_and_root_login_is_fixed(self):
        response, page = self.request("GET", headers=self.auth)
        cookie = response.getheader("Set-Cookie").split(";", 1)[0]
        token = re.search(rb'name="csrf" value="([0-9a-f]{64})"', page).group(1).decode()
        form = {
            "csrf": token,
            "action": "configure",
            "telegram_api_id": "12345",
            "telegram_api_hash": "a-secret-api-hash",
            "vpn_subscription_url": (
                "https://subscription.example/client?token=a-secret-vpn-token"
            ),
            "openrouter_api_key": "a-secret-openrouter-key",
            "openrouter_model": "anthropic/example",
            "upload_host": "receiver.example",
            "upload_port": "22",
            "known_host": "receiver.example ssh-ed25519 AAAAsecret-host-key",
            "consent_expires_at": "2026-08-05T00:00:00Z",
            "confirm_data_scope": "yes",
        }
        headers = dict(self.auth)
        headers.update({
            "Cookie": cookie,
            "Content-Type": "application/x-www-form-urlencoded",
        })
        result, rendered = self.request(
            "POST", headers=headers, body=urlencode(form).encode("utf-8"))
        self.assertEqual(result.status, 200)
        self.assertNotIn(b"a-secret-api-hash", rendered)
        self.assertNotIn(b"a-secret-vpn-token", rendered)
        self.assertNotIn(b"a-secret-openrouter-key", rendered)
        self.assertNotIn(b"AAAAsecret-host-key", rendered)
        command, data = self.ipc.calls[-1]
        self.assertEqual(command, "configure")
        self.assertEqual(data["upload_user"], "root")
        self.assertEqual(
            data["vpn_subscription_url"],
            "https://subscription.example/client?token=a-secret-vpn-token",
        )

    def test_locked_vpn_replacement_is_confirmed_and_never_reflects_url(self):
        self.ipc.value = status("chat_locked")
        response, page = self.request("GET", headers=self.auth)
        self.assertIn(b'name="action" value="replace_vpn"', page)
        self.assertIn(b'name="vpn_subscription_url" type="password"', page)
        self.assertIn(b'name="confirm_vpn_replace"', page)
        cookie = response.getheader("Set-Cookie").split(";", 1)[0]
        token = re.search(
            rb'name="csrf" value="([0-9a-f]{64})"', page).group(1).decode()
        secret_url = "https://subscription.example/sub/?token=live-secret"
        headers = dict(self.auth)
        headers.update({
            "Cookie": cookie,
            "Content-Type": "application/x-www-form-urlencoded",
        })
        form = {
            "csrf": token,
            "action": "replace_vpn",
            "vpn_subscription_url": secret_url,
            "confirm_vpn_replace": "yes",
        }

        result, rendered = self.request(
            "POST", headers=headers, body=urlencode(form).encode("utf-8"))

        self.assertEqual(result.status, 200)
        self.assertEqual(self.ipc.calls[-1], ("replace_vpn", secret_url))
        self.assertNotIn(b"live-secret", rendered)
        self.assertNotIn(secret_url.encode("utf-8"), rendered)

    def test_locked_vpn_replacement_requires_confirmation_before_ipc(self):
        self.ipc.value = status("chat_locked")
        response, page = self.request("GET", headers=self.auth)
        cookie = response.getheader("Set-Cookie").split(";", 1)[0]
        token = re.search(
            rb'name="csrf" value="([0-9a-f]{64})"', page).group(1).decode()
        headers = dict(self.auth)
        headers.update({
            "Cookie": cookie,
            "Content-Type": "application/x-www-form-urlencoded",
        })
        before = list(self.ipc.calls)
        secret_url = "https://subscription.example/sub/?token=unconfirmed"

        result, rendered = self.request(
            "POST", headers=headers, body=urlencode({
                "csrf": token,
                "action": "replace_vpn",
                "vpn_subscription_url": secret_url,
            }).encode("utf-8"))

        self.assertEqual(result.status, 200)
        self.assertEqual(self.ipc.calls, before + [("status", None)])
        self.assertNotIn(b"unconfirmed", rendered)

    def test_vpn_repair_status_is_bounded_and_redacted(self):
        value = status("chat_locked")
        value.update({
            "vpn_repair_state": "testing",
            "vpn_repair_attempted": 3,
            "vpn_repair_error_type": "TelegramProbeError",
        })
        rendered = render_status(value, "a" * 64)
        self.assertIn("Проверка нового VPN", rendered)
        self.assertIn("testing", rendered)
        self.assertIn("3", rendered)
        self.assertIn("TelegramProbeError", rendered)

        secret_url = "https://subscription.example/sub/?token=status-secret"
        value.update({
            "vpn_repair_state": {"secret": secret_url},
            "vpn_repair_attempted": secret_url,
            "vpn_repair_error_type": secret_url,
        })
        rendered = render_status(value, "a" * 64)
        self.assertNotIn(secret_url, rendered)
        self.assertNotIn("status-secret", rendered)

    def test_vpn_migration_blocks_every_telegram_action(self):
        value = status("configured")
        value.update(
            vpn_configured=False,
            vpn_ready=False,
            vpn_migration_required=True,
        )
        body = render_status(value, "a" * 64)
        self.assertIn("Требуется новая настройка VPN", body)
        self.assertIn("factory reset", body)
        for action in (
            "send_code", "submit_code", "submit_password",
            "resolve_chat_links", "activate_monitoring", "run_now",
        ):
            self.assertNotIn(f'name="action" value="{action}"', body)

    def test_csrf_is_required(self):
        headers = dict(self.auth)
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        response, page = self.request(
            "POST", headers=headers,
            body=urlencode({"csrf": "0" * 64, "action": "run_now"}).encode())
        self.assertEqual(response.status, 200)
        self.assertIn("Операция не выполнена".encode(), page)
        self.assertNotIn(("run_now", None), self.ipc.calls)

    def test_reset_is_visible_in_every_phase_and_renewal_is_explicit(self):
        for phase in ("fresh", "configured", "code_sent", "password_required",
                      "authenticated", "resolving_links", "dialogs_listed",
                      "chat_locked", "unavailable"):
            with self.subTest(phase=phase):
                body = _layout(render_status(status(phase), "a" * 64), "a" * 64).decode()
                self.assertIn('name="action" value="reset"', body)
                self.assertIn('name="confirm_reset"', body)
        locked = render_status(status("chat_locked"), "a" * 64)
        self.assertIn('name="action" value="renew_consent"', locked)
        self.assertIn('name="confirm_renew"', locked)

    def test_unconfirmed_logout_blocks_setup_and_requires_explicit_manual_ack(self):
        warning = status("fresh")
        warning["revocation_required"] = True
        warning["last_error_type"] = "TelegramLogoutUnconfirmed"
        body = render_status(warning, "a" * 64)
        self.assertIn("Telegram logout не подтверждён", body)
        self.assertIn("Settings → Devices", body)
        self.assertIn('name="action" value="ack_manual_revocation"', body)
        self.assertIn('name="confirm_manual_revocation"', body)
        self.assertNotIn("Telegram API ID", body)

    def test_expired_prelock_consent_hides_chat_read_actions(self):
        for phase, forbidden in (
                ("configured", 'name="action" value="send_code"'),
                ("code_sent", 'name="action" value="submit_code"'),
                ("password_required", 'name="action" value="submit_password"'),
                ("authenticated", 'name="action" value="resolve_chat_links"'),
                ("resolving_links", 'name="action" value="resolve_chat_links"'),
                ("dialogs_listed", 'name="action" value="select_chats"')):
            with self.subTest(phase=phase):
                value = status(phase)
                value["consent_active"] = False
                body = render_status(value, "a" * 64)
                self.assertIn("Согласие истекло", body)
                self.assertIn("factory reset", body)
                self.assertNotIn(forbidden, body)

    def test_active_prelock_consent_keeps_each_setup_action_visible(self):
        for phase, action in (
                ("configured", "send_code"),
                ("code_sent", "submit_code"),
                ("password_required", "submit_password"),
                ("authenticated", "resolve_chat_links"),
                ("dialogs_listed", "select_chats")):
            with self.subTest(phase=phase):
                body = render_status(status(phase), "a" * 64)
                self.assertIn(f'name="action" value="{action}"', body)

    def test_message_links_then_multiselect_and_explicit_activation(self):
        self.ipc.value = status("authenticated")
        response, page = self.request("GET", headers=self.auth)
        self.assertIn(b'name="chat_links"', page)
        self.assertNotIn(b'name="chat_id"', page)
        cookie = response.getheader("Set-Cookie").split(";", 1)[0]
        token = re.search(
            rb'name="csrf" value="([0-9a-f]{64})"', page).group(1).decode()
        headers = dict(self.auth)
        headers.update({"Cookie": cookie,
                        "Content-Type": "application/x-www-form-urlencoded"})
        body = urlencode({
            "csrf": token,
            "action": "resolve_chat_links",
            "chat_links": (
                " https://t.me/c/124/10 \n\n"
                "https://t.me/public_group/20\n"
            ),
        }).encode()
        result, rendered = self.request("POST", headers=headers, body=body)
        self.assertEqual(result.status, 200)
        self.assertNotIn(b"https://t.me/c/124/10", rendered)
        self.assertNotIn(b"https://t.me/public_group/20", rendered)
        self.assertEqual(self.ipc.calls[-1], (
            "resolve_chat_links",
            ["https://t.me/c/124/10", "https://t.me/public_group/20"],
        ))

        listed = status("dialogs_listed")
        listed["selection_id"] = "22345678-1234-4678-9234-567812345678"
        listed["dialogs"] = [
            {"chat_id": -100124, "title": "A", "kind": "channel"},
            {"chat_id": -100123, "title": "B", "kind": "channel"},
        ]
        self.ipc.value = listed
        response, page = self.request("GET", headers=self.auth)
        self.assertEqual(page.count(b'name="chat_id"'), 2)
        cookie = response.getheader("Set-Cookie").split(";", 1)[0]
        token = re.search(rb'name="csrf" value="([0-9a-f]{64})"', page).group(1).decode()
        headers = dict(self.auth)
        headers.update({"Cookie": cookie,
                        "Content-Type": "application/x-www-form-urlencoded"})
        form = [
            ("csrf", token), ("action", "select_chats"),
            ("selection_id", listed["selection_id"]),
            ("chat_id", "-100124"), ("chat_id", "-100123"),
            ("confirm_lock", "yes"),
        ]
        result, _ = self.request(
            "POST", headers=headers, body=urlencode(form).encode())
        self.assertEqual(result.status, 200)
        self.assertEqual(self.ipc.calls[-1], ("select_chats", {
            "selection_id": listed["selection_id"],
            "chat_ids": ["-100124", "-100123"],
        }))

        locked = status("chat_locked")
        self.ipc.value = locked
        response, page = self.request("GET", headers=self.auth)
        self.assertIn(b'name="action" value="activate_monitoring"', page)
        cookie = response.getheader("Set-Cookie").split(";", 1)[0]
        token = re.search(rb'name="csrf" value="([0-9a-f]{64})"', page).group(1).decode()
        headers["Cookie"] = cookie
        body = urlencode({
            "csrf": token, "action": "activate_monitoring",
            "confirm_activation": "yes",
        }).encode()
        self.request("POST", headers=headers, body=body)
        self.assertEqual(self.ipc.calls[-1], ("activate_monitoring", None))

    def test_message_link_count_is_bounded_before_ipc(self):
        self.ipc.value = status("authenticated")
        response, page = self.request("GET", headers=self.auth)
        cookie = response.getheader("Set-Cookie").split(";", 1)[0]
        token = re.search(
            rb'name="csrf" value="([0-9a-f]{64})"', page).group(1).decode()
        headers = dict(self.auth)
        headers.update({"Cookie": cookie,
                        "Content-Type": "application/x-www-form-urlencoded"})
        before = list(self.ipc.calls)
        body = urlencode({
            "csrf": token,
            "action": "resolve_chat_links",
            "chat_links": "\n".join(
                f"https://t.me/group_{index}/1" for index in range(17)),
        }).encode()
        result, page = self.request("POST", headers=headers, body=body)
        self.assertEqual(result.status, 200)
        self.assertIn("Проверьте ссылки".encode(), page)
        self.assertEqual(self.ipc.calls, before + [("status", None)])

    def test_ui_discloses_exact_data_scope_and_first_activation_effect(self):
        fresh = render_status(status("fresh"), "a" * 64)
        self.assertIn("VLESS/REALITY subscription URL", fresh)
        self.assertIn("share-ссылок или Clash YAML", fresh)
        self.assertIn("не сохраняется", fresh)
        self.assertIn("ZDR OpenRouter", fresh)
        self.assertIn("фрагментом до 300 UTF-16", fresh)
        self.assertIn("помечать просмотренные сообщения", fresh)
        authenticated = render_status(status("authenticated"), "a" * 64)
        self.assertIn("включая последние сообщения", authenticated)
        self.assertIn("не сохраняет ссылки или полученные тексты", authenticated)
        interrupted = render_status(status("resolving_links"), "a" * 64)
        self.assertIn("Повторный запрос заблокирован", interrupted)
        locked = render_status(status("chat_locked"), "a" * 64)
        self.assertIn("упоминания в Sunny не отправляются", locked)
        self.assertIn("значки «@» упоминаний останутся", locked)
        self.assertIn("durable baseline ACK", locked)


class TestBugOnlinePresenceUi20260913(unittest.TestCase):
    """Интерфейс описывает суточный режим, а не минутный watcher.

    13.09.2026 collector перестал ходить в Telegram раз в минуту: теперь
    только окно 08:00–09:45 МСК, а раз в 5 минут — проверка связи с
    приёмником. Текст о «минутном watcher» и отправке упоминаний стал бы
    ложным описанием того, что приложение делает с аккаунтом."""

    def test_locked_page_describes_the_daily_window_and_no_mentions(self):
        page = render_status(status("chat_locked"), "a" * 64)
        document = _layout(page, "a" * 64).decode("utf-8")
        self.assertIn("08:00–09:45 МСК", page)
        self.assertIn("раз в 5 минут", page)
        self.assertNotIn("минутный watcher", page)
        # Текст согласия (продление scope) сознательно не меняется вместе с
        # CONSENT_SCOPE; меняется описание того, что приложение делает.
        self.assertNotIn("Финальный mention-фрагмент", document)
        self.assertIn("Упоминания в Sunny не отправляются", document)

    def test_read_ack_outcome_is_rendered_and_sanitized(self):
        value = status("chat_locked")
        value.update(read_ack_result="read_ack_partial",
                     read_ack_error_type="ConnectionError")
        page = render_status(value, "a" * 64)
        self.assertIn("read_ack_partial — ConnectionError", page)

        for hostile in ("<script>", ["read_acked"], {"x": 1}):
            value.update(read_ack_result=hostile,
                         read_ack_error_type="<img src=x>")
            page = render_status(value, "a" * 64)
            self.assertNotIn("<script>", page)
            self.assertNotIn("<img", page)
            self.assertIn("ещё не выполнялась — CollectorError", page)


class TestBugDigestFailureRendering20261002(unittest.TestCase):
    """Последний отказ выпуска виден в интерфейсе — только служебные поля.

    02.10.2026 выпуск не собрался 13 попыток подряд, а интерфейс показывал
    одно `OpenRouterError`: причину установить не удалось."""

    def _page(self, failure=None, runs=None):
        value = status("chat_locked")
        value["last_digest_failure"] = failure
        value["recent_runs"] = runs or []
        return render_status(value, "a" * 64)

    def test_failure_fields_are_rendered(self):
        page = self._page({
            "at": "2026-10-02T05:43:30+00:00", "error_type": "OpenRouterError",
            "code": "finish_reason", "finish_reason": "content_filter",
            "native_finish_reason": "refusal", "completion_tokens": 12,
            "provider": "Amazon Bedrock", "generation_id": "gen-17-abc",
            "model": "z-ai/glm-5.3",
        }, runs=[{"at": "2026-10-02T05:43:30+00:00", "result": "error",
                  "error_type": "OpenRouterError",
                  "error_detail": "finish_reason:content_filter"}])
        self.assertIn("Последний отказ выпуска", page)
        for text in ("2026-10-02T05:43:30", "код: finish_reason",
                     "finish: content_filter", "native: refusal",
                     "выходных токенов: 12", "провайдер: Amazon Bedrock",
                     "id генерации: gen-17-abc", "модель: z-ai/glm-5.3",
                     "OpenRouterError (finish_reason:content_filter)"):
            self.assertIn(text, page)

    def test_absent_or_hostile_failure_renders_nothing_unsafe(self):
        self.assertNotIn("Последний отказ выпуска", self._page(None))
        self.assertNotIn("Последний отказ выпуска",
                         self._page({"error_type": "<script>"}))
        page = self._page({
            "at": "<img src=x>", "error_type": "OpenRouterError",
            "code": "<script>", "http_status": "402",
            "provider": "<b>x</b>", "generation_id": "gen/../../x",
            "completion_tokens": True,
        }, runs=[{"at": "2026-10-02T05:43:30+00:00", "result": "error",
                  "error_type": "OpenRouterError",
                  "error_detail": "<script>alert(1)</script>"}])
        self.assertIn("Последний отказ выпуска", page)
        for hostile in ("<script>", "<img", "<b>", "gen/../", "HTTP:",
                        "выходных токенов"):
            self.assertNotIn(hostile, page)


class TestChatDisplayRendering20261006(unittest.TestCase):
    """Форма значков чатов: только палитра, всё экранируется."""

    def test_form_lists_each_chat_with_current_choice(self):
        value = status("chat_locked")
        value["chats"] = [
            {"chat_id": -1001, "title": "Клуб <b>", "kind": "channel",
             "display": {"emoji": "🏛", "kind": "news", "short_name": "Клуб"}},
            {"chat_id": -1002, "title": "Дом", "kind": "chat",
             "display": {"emoji": "<script>", "kind": "evil", "short_name": None}},
        ]
        page = render_status(value, "a" * 64)
        self.assertIn("Оформление выпуска", page)
        self.assertIn('value="🏛" selected', page)
        self.assertIn('value="news" selected', page)
        self.assertIn('value="Клуб"', page)
        self.assertIn('name="chat_id" value="-1002"', page)
        self.assertNotIn("<script>", page)
        self.assertNotIn("Клуб <b>", page)
        self.assertIn('name="rich" value="off" checked', page)
        value["digest_rich"] = True
        page = render_status(value, "a" * 64)
        self.assertIn('name="rich" value="on" checked', page)


class TestRecentRunsRendering20260817(unittest.TestCase):
    """Журнал прогонов виден в интерфейсе и санитизируется как всё остальное."""

    def _page(self, runs):
        value = status("chat_locked")
        value["recent_runs"] = runs
        return render_status(value, "a" * 64)

    def test_journal_shows_results_errors_and_repeat_counts(self):
        page = self._page([
            {"at": "2026-08-17T10:00:00+00:00", "result": "digest_cooldown",
             "error_type": None, "repeated": 4},
            {"at": "2026-08-17T10:05:00+00:00", "result": "error",
             "error_type": "OpenRouterError", "failed_chat_count": 0},
        ])
        self.assertIn("Журнал прогонов", page)
        self.assertIn("digest_cooldown", page)
        self.assertIn("×4", page)
        self.assertIn("OpenRouterError", page)
        self.assertIn("2026-08-17T10:05:00", page)

    def test_hostile_values_cannot_inject_markup(self):
        page = self._page([
            {"at": "<img src=x onerror=alert(1)>", "result": "<script>",
             "error_type": "<script>alert(1)</script>", "repeated": "3"},
        ])
        self.assertNotIn("<script>", page)
        self.assertNotIn("<img", page)
        self.assertIn("unknown", page)

    def test_empty_or_broken_journal_renders_nothing(self):
        for rows in (None, [], "не список", [42, "мусор"]):
            self.assertNotIn("Журнал прогонов", self._page(rows))



class TestBugConsentRouteUi20261221(unittest.TestCase):
    """Выбор маршрута сводки при продлении согласия (Umbrel 0.3.7).

    Решение Ивана 21.12.2026: подписку Claude Max включает продление согласия
    с passkey. Форма защищённого веба честно описывает оба маршрута и по
    умолчанию держит текущий; legacy-форма без vault продлевает только V1;
    строка статуса показывает маршрут и последний отказ подписки."""

    LEGACY_CONFIRM = ("Продлеваю тот же scope: дневной текст в ZDR OpenRouter, "
                      "mention-фрагменты в Sunny и Telegram read-ACK только для уже "
                      "зафиксированных групп.")

    def locked(self, **changes):
        value = status("chat_locked")
        value.update(changes)
        return value

    def test_legacy_form_keeps_the_v1_renewal_without_a_route_choice(self):
        page = render_status(self.locked(subscription_route=True), "a" * 64)
        self.assertIn(self.LEGACY_CONFIRM, page)
        self.assertNotIn('name="consent_scope"', page)
        self.assertNotIn("Подписка Claude", page)

    def test_choice_defaults_to_the_current_route_and_names_both_honestly(self):
        for route, checked in ((False, "openrouter"), (True, "subscription"), (None, "openrouter")):
            with self.subTest(route=route):
                page = render_status(self.locked(subscription_route=route), "a" * 64,
                                     subscription_choice=True)
                radios = re.findall(r'<input type="radio" name="consent_scope" value="(\w+)" required( checked)?>', page)
                self.assertEqual([value for value, _ in radios], ["openrouter", "subscription"])
                self.assertEqual([value for value, mark in radios if mark], [checked])
                self.assertNotIn(self.LEGACY_CONFIRM, page)
                self.assertIn("Только OpenRouter с ZDR. Сервер Sunny текст не видит.", page)
                self.assertIn("уходит в Anthropic без гарантии ZDR", page)
                self.assertIn("При сбое — OpenRouter с ZDR.", page)
                self.assertIn('name="confirm_renew" value="yes" required', page)

    def test_status_row_shows_the_route_and_the_last_subscription_failure(self):
        failure = {"at": "2026-12-21T05:10:00+00:00", "label": "subscription_error:daily_limit"}
        page = render_status(self.locked(subscription_route=True, last_subscription_failure=failure),
                             "a" * 64, subscription_choice=True)
        self.assertIn("<dt>Подписка Claude</dt><dd>включена · последний отказ "
                      "<code>2026-12-21T05:10:00+00:00</code> subscription_error:daily_limit</dd>", page)
        page = render_status(self.locked(subscription_route=False), "a" * 64,
                             subscription_choice=True)
        self.assertIn("<dt>Подписка Claude</dt><dd>выключена</dd>", page)

    def test_hostile_failure_values_are_not_rendered(self):
        for failure in ({"at": "2026-12-21T05:10:00+00:00", "label": "<script>"},
                        {"at": "<img src=x>", "label": "subscription_error:busy"},
                        "subscription_error:busy", None):
            with self.subTest(failure=failure):
                page = render_status(self.locked(subscription_route="yes",
                                                 last_subscription_failure=failure),
                                     "a" * 64, subscription_choice=True)
                self.assertNotIn("<script>", page)
                self.assertNotIn("<img", page)
                self.assertIn("<dt>Подписка Claude</dt><dd>выключена", page)
        page = render_status(self.locked(last_subscription_failure={
            "at": "<img src=x>", "label": "subscription_error:busy"}), "a" * 64,
            subscription_choice=True)
        self.assertIn("последний отказ <code>—</code> subscription_error:busy", page)

    def test_secure_page_offers_the_choice_and_names_the_manual_route(self):
        from sunny_digest.secure_web import _content
        value = self.locked(security_state="unlocked", view_authorized=True,
                            trusted_origin="https://admin.example.test",
                            monitoring_active=True, subscription_route=True)
        page = _content(value, "a" * 64)
        self.assertIn('name="consent_scope" value="subscription" required checked', page)
        self.assertIn("через подписку Claude (при сбое — через OpenRouter)", page)
        value["subscription_route"] = False
        page = _content(value, "a" * 64)
        self.assertIn("обработает новые сообщения через OpenRouter и пришлёт", page)

    def test_signed_renewal_sends_the_chosen_scope(self):
        from pathlib import Path
        source = (Path(__file__).parent.parent / "src/sunny_digest/security.js").read_text("utf-8")
        self.assertIn('return ["operation", "renew_consent", '
                      '{value:values.consent_expires_at,scope:values.consent_scope}]', source)


if __name__ == "__main__":
    unittest.main()

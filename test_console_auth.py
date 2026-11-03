"""Security and response-contract tests for the self-hosted ACP console."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import unittest
from contextlib import contextmanager
from email.message import Message
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import gateway


class ConsoleAuthTests(unittest.TestCase):
    def setUp(self):
        self.names = ("ACP_GITHUB_CLIENT_ID", "ACP_GITHUB_CLIENT_SECRET",
                      "ACP_CONSOLE_ENCRYPTION_KEY", "ACP_CONSOLE_BASE_URL",
                      "ACP_GITHUB_APP_INSTALL_URL")
        self.previous = {name: os.environ.get(name) for name in self.names}
        os.environ["ACP_GITHUB_CLIENT_ID"] = "Iv1.1234567890abcdef"
        os.environ["ACP_GITHUB_CLIENT_SECRET"] = "synthetic-secret"
        os.environ["ACP_CONSOLE_ENCRYPTION_KEY"] = base64.urlsafe_b64encode(
            b"test-only-console-key-32-bytes!!").decode().rstrip("=")
        os.environ["ACP_CONSOLE_BASE_URL"] = "https://console.example.test"
        os.environ["ACP_GITHUB_APP_INSTALL_URL"] = "https://github.com/apps/acp/installations/new"

    def tearDown(self):
        for name, value in self.previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value

    def test_configuration_is_validated_for_oauth(self):
        config = gateway.console_configuration()
        self.assertEqual(config["redirect_uri"],
                         "https://console.example.test/console/auth/github/callback")
        self.assertEqual(len(config["encryption_key"]), 32)

    def test_session_response_never_includes_oauth_secret(self):
        class NullContext:
            def __enter__(self):
                return None

            def __exit__(self, *_):
                return False

        handler = object.__new__(gateway.Handler)
        captured = {}
        handler.reply = lambda code, body, headers=None: captured.update(code=code, body=body)
        with (patch.object(gateway, "console_configuration", return_value={
                  "client_id": "Iv1.synthetic", "client_secret": "must-never-leak",
                  "encryption_key": bytes(32), "base_url": "https://console.example.test",
                  "redirect_uri": "https://console.example.test/console/auth/github/callback",
                  "install_url": None}),
              patch.object(gateway.postgres_store, "enabled", return_value=True),
              patch.object(gateway.postgres_store, "database_configured", return_value=True),
              patch.object(gateway.postgres_store, "transaction", return_value=NullContext()),
              patch.object(gateway, "console_cookie", return_value="")):
            handler.console_get("/console/api/session", lambda _name: "")
        self.assertEqual(captured["code"], 200)
        self.assertEqual(captured["body"], {"auth_available": True, "authenticated": False,
                                             "install_url": None})
        self.assertNotIn("must-never-leak", json.dumps(captured["body"]))

    def test_setup_message_reports_only_missing_prerequisites(self):
        os.environ["ACP_GITHUB_CLIENT_ID"] = ""
        os.environ["ACP_GITHUB_CLIENT_SECRET"] = ""
        os.environ["ACP_CONSOLE_BASE_URL"] = ""
        message = gateway.console_setup_message(None, postgres_configured=False)
        self.assertEqual(
            message,
            "Configure GitHub OAuth client ID and secret, ACP_CONSOLE_BASE_URL, and a configured PostgreSQL connection to enable console sign-in.",
        )
        self.assertNotIn("encryption key", message)

    def test_insecure_remote_origin_and_bad_install_url_fail_closed(self):
        os.environ["ACP_CONSOLE_BASE_URL"] = "http://console.example.test"
        self.assertIsNone(gateway.console_configuration())
        os.environ["ACP_CONSOLE_BASE_URL"] = "https://console.example.test"
        os.environ["ACP_GITHUB_APP_INSTALL_URL"] = "https://attacker.example/apps/acp/installations/new"
        self.assertIsNone(gateway.console_configuration())

    def test_token_ciphertext_is_bound_to_session_user_and_token_type(self):
        key = bytes(range(32))
        encrypted = gateway.console_encrypt("ghu_synthetic", key=key, session_hash="a" * 64,
                                            user_id=42, token_name="access")
        self.assertEqual(gateway.console_decrypt(encrypted, key=key, session_hash="a" * 64,
                                                 user_id=42, token_name="access"), "ghu_synthetic")
        with self.assertRaises(gateway.postgres_store.StorageError):
            gateway.console_decrypt(encrypted, key=key, session_hash="b" * 64,
                                    user_id=42, token_name="access")

    def test_oauth_start_uses_state_binding_pkce_and_persisted_attempt(self):
        class Store:
            def delete_expired_console_oauth_attempts(self, now):
                self.deleted_at = now

            def save_console_oauth_attempt(self, *args):
                self.attempt = args

        store = Store()

        @contextmanager
        def transaction():
            yield store

        handler = object.__new__(gateway.Handler)
        captured = {}
        handler.reply = lambda code, body, headers=None: captured.update(
            code=code, body=body, headers=headers)
        config = gateway.console_configuration()
        with patch.object(gateway.postgres_store, "transaction", transaction):
            handler.console_oauth_start(config)

        self.assertEqual(captured["code"], 302)
        headers = captured["headers"]
        location = next(value for name, value in headers if name == "Location")
        query = parse_qs(urlsplit(location).query)
        self.assertEqual(query["client_id"], [config["client_id"]])
        self.assertEqual(query["code_challenge_method"], ["S256"])
        self.assertEqual(query["scope"], ["offline_access"])
        state_cookie = next(value for name, value in headers if name == "Set-Cookie"
                            and value.startswith(gateway.CONSOLE_COOKIE_OAUTH + "="))
        binding_cookie = next(value for name, value in headers if name == "Set-Cookie"
                              and value.startswith(gateway.CONSOLE_COOKIE_BINDING + "="))
        state = state_cookie.split("=", 1)[1].split(";", 1)[0]
        binding = binding_cookie.split("=", 1)[1].split(";", 1)[0]
        state_hash, binding_hash, ciphertext, created_at, expires_at = store.attempt
        self.assertEqual(state_hash, hashlib.sha256(state.encode()).hexdigest())
        self.assertEqual(binding_hash, hashlib.sha256(binding.encode()).hexdigest())
        verifier = gateway.AESGCM(config["encryption_key"]).decrypt(
            ciphertext[:12], ciphertext[12:], f"acp-console-oauth-v1:{state_hash}".encode()).decode()
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        self.assertEqual(query["code_challenge"], [challenge])
        self.assertGreater(expires_at, created_at)
        self.assertIn("HttpOnly", state_cookie)
        self.assertIn("Secure", binding_cookie)

    def test_oauth_callback_consumes_bound_state_and_stores_only_encrypted_tokens(self):
        config = gateway.console_configuration()
        state, binding, code = "s" * 43, "b" * 43, "c" * 32
        state_hash = gateway.console_hash(state)
        verifier = "v" * 64
        nonce = bytes(range(12))
        aad = f"acp-console-oauth-v1:{state_hash}".encode("ascii")
        verifier_ciphertext = nonce + gateway.AESGCM(config["encryption_key"]).encrypt(
            nonce, verifier.encode("ascii"), aad)

        class Store:
            def take_console_oauth_attempt(self, actual_state, actual_binding, now):
                self.take = (actual_state, actual_binding, now)
                return {"code_verifier_ciphertext": verifier_ciphertext}

            def delete_expired_console_sessions(self, now):
                self.cleaned_at = now

            def create_console_session(self, *args):
                self.session = args

        store = Store()
        transactions = 0

        @contextmanager
        def transaction():
            nonlocal transactions
            transactions += 1
            yield store

        handler = object.__new__(gateway.Handler)
        handler.path = f"/console/auth/github/callback?code={code}&state={state}"
        captured = {}
        handler.reply = lambda status, body, headers=None: captured.update(
            status=status, body=body, headers=headers)
        token_reply = {"access_token": "ghu_" + "a" * 32, "refresh_token": "ghr_" + "b" * 32,
                       "expires_in": 3600, "refresh_token_expires_in": 864000}
        with (patch.object(gateway, "console_configuration", return_value=config),
              patch.object(gateway.postgres_store, "enabled", return_value=True),
              patch.object(gateway.postgres_store, "transaction", transaction),
              patch.object(gateway, "console_cookie", side_effect=lambda _handler, name:
                           state if name == gateway.CONSOLE_COOKIE_OAUTH else binding),
              patch.object(gateway, "github_json", side_effect=[token_reply, {"id": 42, "login": "zachshallbetter"}]) as github,
              patch.object(gateway.secrets, "token_urlsafe", return_value="z" * 64)):
            handler.console_oauth_callback(config)

        self.assertEqual(transactions, 2)
        self.assertEqual(store.take[:2], (state_hash, gateway.console_hash(binding)))
        self.assertEqual(github.call_count, 2)
        self.assertIsNotNone(store.cleaned_at)
        self.assertEqual(github.call_args_list[0].kwargs["body"]["code_verifier"], verifier)
        self.assertEqual(captured["status"], 302)
        self.assertEqual(next(value for name, value in captured["headers"] if name == "Location"),
                         "/console/?connected=1")
        (session_hash, user_id, login, access_ciphertext, refresh_ciphertext,
         access_expiry, refresh_expiry, created_at, session_expiry) = store.session
        self.assertEqual(session_hash, gateway.console_hash("z" * 64))
        self.assertEqual((user_id, login), (42, "zachshallbetter"))
        self.assertEqual(gateway.console_decrypt(access_ciphertext, key=config["encryption_key"],
                                                 session_hash=session_hash, user_id=user_id,
                                                 token_name="access"), token_reply["access_token"])
        self.assertEqual(gateway.console_decrypt(refresh_ciphertext, key=config["encryption_key"],
                                                 session_hash=session_hash, user_id=user_id,
                                                 token_name="refresh"), token_reply["refresh_token"])
        self.assertLess(created_at, access_expiry)
        self.assertLess(access_expiry, refresh_expiry)
        self.assertLess(refresh_expiry, session_expiry)

    def test_oauth_callback_rejects_duplicate_state_without_github_call(self):
        handler = object.__new__(gateway.Handler)
        handler.path = "/console/auth/github/callback?code=one&state=first&state=second"
        captured = {}
        handler.reply = lambda status, body, headers=None: captured.update(
            status=status, body=body, headers=headers)
        with (patch.object(gateway, "console_configuration", return_value=gateway.console_configuration()),
              patch.object(gateway.postgres_store, "enabled", return_value=True),
              patch.object(gateway, "console_cookie", return_value="b" * 43),
              patch.object(gateway, "github_json") as github):
            handler.console_oauth_callback(gateway.console_configuration())
        github.assert_not_called()
        self.assertEqual(captured["status"], 302)
        self.assertIn("authorization_failed", next(value for name, value in captured["headers"]
                                                    if name == "Location"))

    def test_github_response_parser_rejects_invalid_shapes_and_caps_payload(self):
        class Response:
            status = 200

            def __init__(self, content):
                self.content = content

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def read(self, maximum):
                return self.content

        class Opener:
            def __init__(self, response):
                self.response = response

            def open(self, _request, timeout):
                self.timeout = timeout
                return self.response

        with patch.object(gateway, "CONSOLE_GITHUB_OPENER", Opener(Response(b"[]"))):
            with self.assertRaises(gateway.UpstreamError):
                gateway.github_json("https://api.github.com/user")
        with patch.object(gateway, "CONSOLE_GITHUB_OPENER",
                          Opener(Response(b"{" + b"x" * gateway.CONSOLE_RESPONSE_MAX))):
            with self.assertRaises(gateway.UpstreamError):
                gateway.github_json("https://api.github.com/user")

    def test_unexpected_github_host_is_rejected_before_network(self):
        with patch.object(gateway, "CONSOLE_GITHUB_OPENER") as request:
            with self.assertRaises(gateway.UpstreamError):
                gateway.github_json("https://attacker.example/user")
            request.assert_not_called()

    def test_github_redirects_are_not_followed(self):
        redirect_handler = gateway._RejectConsoleRedirects()
        self.assertIsNone(redirect_handler.redirect_request(
            gateway.Request("https://api.github.com/user"), object(), 302, "Found", {},
            "https://attacker.example/steal"))

    def test_logout_rejects_body_and_closes_unbounded_or_ambiguous_requests(self):
        class Headers(dict):
            def get(self, name, default=None):
                return super().get(name, default)

        for headers in (
            Headers({"Content-Length": "5000"}),
            Headers({"Content-Length": "0", "Transfer-Encoding": "chunked"}),
            Headers({"Content-Length": "invalid"}),
        ):
            handler = object.__new__(gateway.Handler)
            handler.headers = headers
            handler.close_connection = False
            with self.assertRaises(gateway.TargetError):
                handler.console_logout()
            self.assertTrue(handler.close_connection)

        handler = object.__new__(gateway.Handler)
        handler.headers = Headers({"Content-Length": "1"})
        handler.close_connection = False
        discarded = []
        handler.discard_body = lambda *, maximum: discarded.append(maximum)
        with self.assertRaises(gateway.TargetError):
            handler.console_logout()
        self.assertEqual(discarded, [gateway.CONSOLE_BODY_MAX])
        self.assertFalse(handler.close_connection)

    def test_repository_discovery_is_restricted_to_a_user_visible_installation(self):
        class NullContext:
            def __enter__(self):
                return None

            def __exit__(self, *_):
                return False

        handler = object.__new__(gateway.Handler)
        handler.path = "/console/api/repositories?owner=Example-Org"
        captured = {}
        handler.reply = lambda status, body, headers=None: captured.update(status=status, body=body)
        row = {"github_user_id": 42, "github_login": "person"}
        repo = {"id": 99, "name": "private-project", "full_name": "Example-Org/private-project",
                "owner": {"login": "Example-Org"}, "private": True, "default_branch": "main"}
        with (patch.object(gateway.postgres_store, "enabled", return_value=True),
              patch.object(gateway.postgres_store, "transaction", return_value=NullContext()),
              patch.object(gateway, "console_session", return_value=(row, "session", "hash")),
              patch.object(gateway, "console_access_token", return_value="access-token"),
              patch.object(gateway, "console_page", side_effect=[
                  ([{"id": 10, "account": {"id": 101, "login": "Example-Org",
                                             "type": "Organization"}}], False),
                  ([repo], False)]) as page):
            handler.console_get("/console/api/repositories", lambda key: "Example-Org" if key == "owner" else "")
        self.assertEqual(captured["status"], 200)
        self.assertEqual(captured["body"]["repositories"][0]["full_name"], "Example-Org/private-project")
        self.assertEqual(page.call_count, 2)
        self.assertIn("/user/installations/10/repositories", page.call_args_list[1].args[0])

    def test_repository_discovery_refuses_accounts_without_an_available_installation(self):
        class NullContext:
            def __enter__(self):
                return None

            def __exit__(self, *_):
                return False

        handler = object.__new__(gateway.Handler)
        handler.path = "/console/api/repositories?owner=Other-Org"
        handler.reply = lambda *_args, **_kwargs: None
        with (patch.object(gateway.postgres_store, "enabled", return_value=True),
              patch.object(gateway.postgres_store, "transaction", return_value=NullContext()),
              patch.object(gateway, "console_session", return_value=({"github_user_id": 42}, "s", "h")),
              patch.object(gateway, "console_access_token", return_value="access-token"),
              patch.object(gateway, "console_page", return_value=([], False)) as page):
            with self.assertRaises(gateway.TargetError) as error:
                handler.console_get("/console/api/repositories", lambda key: "Other-Org" if key == "owner" else "")
        self.assertEqual(error.exception.code, "GITHUB_INSTALLATION_NOT_FOUND")
        self.assertEqual(page.call_count, 1)

    def test_project_role_grant_records_the_authenticated_actor(self):
        body = json.dumps({"action": "grant", "login": "new-user", "role": "audit_reader"}).encode()
        handler = object.__new__(gateway.Handler)
        handler.path = "/console/api/repositories/acme/repo/roles"
        handler.headers = Message()
        handler.headers["Origin"] = "https://console.example.test"
        handler.headers["X-CSRF-Token"] = "valid-csrf"
        handler.headers["Content-Type"] = "application/json"
        handler.headers["Content-Length"] = str(len(body))
        handler.rfile = io.BytesIO(body)
        captured = {}
        handler.reply = lambda code, response, headers=None: captured.update(code=code, response=response)
        row = {"github_user_id": 7, "github_login": "repo-admin"}

        class Store:
            def console_session(self, *_args, **_kwargs):
                return row

            def grant_console_project_role(self, grant):
                self.grant = grant
                return True

        store = Store()

        @contextmanager
        def transaction():
            yield store

        with (patch.object(gateway, "console_configuration", return_value=gateway.console_configuration()),
              patch.object(gateway.postgres_store, "enabled", return_value=True),
              patch.object(gateway.postgres_store, "transaction", transaction),
              patch.object(gateway, "console_cookie", return_value="s" * 43),
              patch.object(gateway, "console_csrf", return_value="valid-csrf"),
              patch.object(gateway, "github_json", return_value={"id": 9, "login": "new-user", "type": "User"}),
              patch.object(handler, "console_project_identity", return_value=(
                  {"id": 123, "full_name": "acme/repo"},
                  {"id": row["github_user_id"], "login": row["github_login"]}, True)),
              patch.object(gateway, "emit_event") as emit_event):
            handler.console_project_role_post(handler.path)

        self.assertEqual(captured["code"], 200)
        self.assertEqual(captured["response"]["status"], "granted")
        self.assertEqual(store.grant["repository_id"], 123)
        self.assertEqual(store.grant["granted_by_user_id"], 7)
        self.assertEqual(store.grant["github_user_id"], 9)
        emit_event.assert_called_once()

    def test_project_role_change_rejects_cross_origin_before_github_lookup(self):
        body = b'{"action":"grant","login":"new-user","role":"audit_reader"}'
        handler = object.__new__(gateway.Handler)
        handler.path = "/console/api/repositories/acme/repo/roles"
        handler.headers = Message()
        handler.headers["Origin"] = "https://attacker.example.test"
        handler.headers["Content-Length"] = str(len(body))
        handler.rfile = io.BytesIO(body)
        with (patch.object(gateway, "console_configuration", return_value=gateway.console_configuration()),
              patch.object(gateway.postgres_store, "enabled", return_value=True),
              patch.object(gateway, "console_cookie", return_value="s" * 43),
              patch.object(gateway, "github_json") as github):
            with self.assertRaises(gateway.TargetError) as error:
                handler.console_project_role_post(handler.path)
        self.assertEqual(error.exception.code, "CSRF_REJECTED")
        github.assert_not_called()


if __name__ == "__main__":
    unittest.main()

"""Tests for N2 OAuth: token storage, handlers, provider factory."""

import contextlib
import json
import socket
import stat
import threading
import time
import urllib.error
import urllib.request

import pytest
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from gatehouse.tollbooth.config import OAuthConfig
from gatehouse.tollbooth.oauth import (
    FailClosedReauth,
    FileTokenStorage,
    OAuthFlowError,
    TokenStorageError,
    _failclosed_callback,
    _failclosed_redirect,
    _serve_loopback_callback,
    build_oauth_provider,
    oauth_storage_dir,
)

pytestmark = pytest.mark.anyio

SENTINEL_ACCESS = "sentinel-access-token-DO-NOT-LEAK"
SENTINEL_REFRESH = "sentinel-refresh-token-DO-NOT-LEAK"


@pytest.fixture(autouse=True)
def _xdg(tmp_path, monkeypatch):
    """Point the OAuth store at a tmp dir for every test."""
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    return tmp_path


def _token() -> OAuthToken:
    return OAuthToken(
        access_token=SENTINEL_ACCESS,
        token_type="Bearer",
        expires_in=3600,
        refresh_token=SENTINEL_REFRESH,
        scope="mcp:read",
    )


def _client_info() -> OAuthClientInformationFull:
    return OAuthClientInformationFull(
        client_id="client-abc",
        client_secret="sentinel-client-secret",
        redirect_uris=["http://127.0.0.1:8765/callback"],
    )


class TestStorageBoundToAddress:
    """Review W6: tokens were keyed by server name only, so a server renamed onto another's
    name, or moved to a new address, was handed the old server's tokens."""

    @pytest.mark.regression
    async def test_a_sign_in_is_never_sent_to_a_different_address(self):
        await FileTokenStorage("remote", server_url="https://a.example/mcp").set_tokens(_token())
        other = FileTokenStorage("remote", server_url="https://evil.example/mcp")
        with pytest.raises(TokenStorageError, match="not for this server address") as exc:
            await other.get_tokens()
        assert SENTINEL_ACCESS not in str(exc.value)
        same = FileTokenStorage("remote", server_url="https://a.example/mcp")
        assert (await same.get_tokens()).access_token == SENTINEL_ACCESS

    async def test_signing_in_again_replaces_the_old_address(self):
        await FileTokenStorage("remote", server_url="https://a.example/mcp").set_tokens(_token())
        login = FileTokenStorage("remote", strict=False, server_url="https://b.example/mcp")
        assert await login.get_tokens() is None  # treated as absent, so the flow overwrites it
        await login.set_tokens(_token())
        moved = FileTokenStorage("remote", server_url="https://b.example/mcp")
        assert (await moved.get_tokens()).access_token == SENTINEL_ACCESS

    @pytest.mark.regression
    async def test_a_store_saved_before_binding_is_never_sent(self):
        """Cold review W6: an unbound store passed for any address, then got stamped with it."""
        await FileTokenStorage("remote").set_tokens(_token())  # no address, as older stores
        store = FileTokenStorage("remote", server_url="https://a.example/mcp")
        with pytest.raises(TokenStorageError, match="not for this server address"):
            await store.get_tokens()
        login = FileTokenStorage("remote", strict=False, server_url="https://a.example/mcp")
        assert await login.get_tokens() is None
        await login.set_tokens(_token())
        assert json.loads(store.path.read_text())["server_url"] == "https://a.example/mcp"

    async def test_a_trailing_slash_is_the_same_address(self):
        await FileTokenStorage("remote", server_url="https://a.example/mcp").set_tokens(_token())
        same = FileTokenStorage("remote", server_url="https://a.example/mcp/")
        assert (await same.get_tokens()).access_token == SENTINEL_ACCESS


class TestStorageRoundTrip:
    async def test_round_trip_tokens_and_client_info(self):
        store = FileTokenStorage("remote")
        await store.set_client_info(_client_info())
        await store.set_tokens(_token())

        fresh = FileTokenStorage("remote")
        tok = await fresh.get_tokens()
        ci = await fresh.get_client_info()
        assert tok.access_token == SENTINEL_ACCESS
        assert tok.refresh_token == SENTINEL_REFRESH
        assert ci.client_id == "client-abc"
        assert ci.client_secret == "sentinel-client-secret"

    async def test_absent_store_returns_none(self):
        store = FileTokenStorage("nobody")
        assert await store.get_tokens() is None
        assert await store.get_client_info() is None

    async def test_file_and_dir_have_locked_down_permissions(self):
        store = FileTokenStorage("remote")
        await store.set_tokens(_token())
        assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
        assert stat.S_IMODE(store.path.parent.stat().st_mode) == 0o700

    async def test_obtained_at_recorded(self):
        store = FileTokenStorage("remote")
        await store.set_tokens(_token())
        doc = json.loads(store.path.read_text())
        assert doc["obtained_at"] is not None


class TestStorageRejection:
    async def test_loose_permissions_rejected_in_strict_mode(self):
        store = FileTokenStorage("remote")
        await store.set_tokens(_token())
        store.path.chmod(0o644)
        with pytest.raises(TokenStorageError, match="insecure permissions"):
            await store.get_tokens()

    async def test_loose_permissions_ignored_when_not_strict(self):
        FileTokenStorage("remote")  # create dir
        store = FileTokenStorage("remote")
        await store.set_tokens(_token())
        store.path.chmod(0o644)
        lenient = FileTokenStorage("remote", strict=False)
        assert await lenient.get_tokens() is None  # treated as absent

    async def test_loose_dir_permissions_rejected_in_strict_mode(self):
        store = FileTokenStorage("remote")
        await store.set_tokens(_token())
        store.path.parent.chmod(0o755)
        try:
            with pytest.raises(TokenStorageError, match="insecure permissions"):
                await store.get_tokens()
        finally:
            store.path.parent.chmod(0o700)

    async def test_symlink_store_rejected_in_strict_mode(self, tmp_path):
        store = FileTokenStorage("remote")
        await store.set_tokens(_token())
        # Replace the real file with a symlink to a 0600 file elsewhere.
        target = tmp_path / "elsewhere.json"
        target.write_text(store.path.read_text())
        target.chmod(0o600)
        store.path.unlink()
        store.path.symlink_to(target)
        with pytest.raises(TokenStorageError, match="symlink"):
            await store.get_tokens()

    async def test_malformed_json_rejected_in_strict_mode(self):
        store = FileTokenStorage("remote")
        await store.set_tokens(_token())  # establishes the dir at 0700
        store.path.write_text("{not json")
        store.path.chmod(0o600)
        with pytest.raises(TokenStorageError, match="the saved sign-in file is damaged"):
            await store.get_tokens()

    async def test_path_traversal_name_rejected(self):
        with pytest.raises(TokenStorageError, match="not a valid credential filename"):
            FileTokenStorage("../escape")


class TestStorageSecretHygiene:
    async def test_sentinel_never_in_rejection_message(self):
        store = FileTokenStorage("remote")
        await store.set_tokens(_token())
        store.path.chmod(0o604)
        with pytest.raises(TokenStorageError) as excinfo:
            await store.get_tokens()
        assert SENTINEL_ACCESS not in str(excinfo.value)
        assert SENTINEL_REFRESH not in str(excinfo.value)

    async def test_describe_returns_no_token_values(self):
        store = FileTokenStorage("remote")
        await store.set_tokens(_token())
        info = store.describe()
        assert info["expires_in"] == 3600
        assert info["has_refresh_token"] is True
        assert SENTINEL_ACCESS not in json.dumps(info)
        assert SENTINEL_REFRESH not in json.dumps(info)

    async def test_delete_removes_file(self):
        store = FileTokenStorage("remote")
        await store.set_tokens(_token())
        assert store.delete() is True
        assert store.delete() is False
        assert await store.get_tokens() is None


def test_storage_dir_honors_xdg(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "custom"))
    assert oauth_storage_dir() == tmp_path / "custom" / "gatehouse" / "oauth"


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _fire(url: str, delay: float = 0.2) -> None:
    """Hit the loopback callback from a daemon thread after a short delay, so
    the awaited `_serve_loopback_callback` can propagate its own exception
    cleanly (no task-group ExceptionGroup wrapping)."""

    # No proxies: on macOS the first urlopen consults the system proxy configuration, which
    # made the FIRST callback test of a run fail on CI runners. A browser never proxies
    # 127.0.0.1, so neither does this stand-in.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _bg() -> None:
        time.sleep(delay)
        with contextlib.suppress(urllib.error.HTTPError, OSError):
            opener.open(url, timeout=5).close()

    threading.Thread(target=_bg, daemon=True).start()


class TestLoopbackCallback:
    async def test_returns_code_on_matching_state(self):
        port = _free_port()
        _fire(f"http://127.0.0.1:{port}/callback?code=the-code&state=xyz")
        code, state = await _serve_loopback_callback("xyz", port, timeout=5)
        assert code == "the-code"
        assert state == "xyz"

    async def test_state_mismatch_rejected_without_returning_code(self):
        port = _free_port()
        _fire(f"http://127.0.0.1:{port}/callback?code=the-code&state=WRONG")
        with pytest.raises(OAuthFlowError, match="state mismatch"):
            await _serve_loopback_callback("xyz", port, timeout=5)

    async def test_missing_code_rejected(self):
        port = _free_port()
        _fire(f"http://127.0.0.1:{port}/callback?state=xyz")
        with pytest.raises(OAuthFlowError, match="missing authorization code"):
            await _serve_loopback_callback("xyz", port, timeout=5)

    async def test_times_out_when_no_redirect(self):
        port = _free_port()
        with pytest.raises(OAuthFlowError, match="timed out"):
            await _serve_loopback_callback("xyz", port, timeout=0.5)

    async def test_no_expected_state_rejects_fail_closed(self):
        # Callback invoked before a state was captured (None) must reject, never
        # accept an unverifiable redirect.
        port = _free_port()
        _fire(f"http://127.0.0.1:{port}/callback?code=c&state=anything")
        with pytest.raises(OAuthFlowError, match="state mismatch"):
            await _serve_loopback_callback(None, port, timeout=5)

    async def test_non_callback_path_ignored(self):
        # A stray GET (favicon, probe) gets 404 and does NOT complete the flow.
        port = _free_port()
        _fire(f"http://127.0.0.1:{port}/favicon.ico")
        with pytest.raises(OAuthFlowError, match="timed out"):
            await _serve_loopback_callback("xyz", port, timeout=1.5)

    async def test_code_value_never_in_error_message(self):
        port = _free_port()
        _fire(f"http://127.0.0.1:{port}/callback?code=secret-code&state=BAD")
        with pytest.raises(OAuthFlowError) as excinfo:
            await _serve_loopback_callback("xyz", port, timeout=5)
        assert "secret-code" not in str(excinfo.value)


class TestProviderFactory:
    async def test_run_mode_wires_failclosed_and_strict_storage(self):
        provider = build_oauth_provider(
            "remote", "https://mcp.example.com/mcp", OAuthConfig(type="oauth"),
            interactive=False,
        )
        assert provider.context.redirect_handler is _failclosed_redirect
        assert provider.context.callback_handler is _failclosed_callback
        assert provider.context.storage.strict is True

    async def test_interactive_mode_wires_real_handlers_and_lenient_storage(self):
        provider = build_oauth_provider(
            "remote", "https://mcp.example.com/mcp",
            OAuthConfig(type="oauth", callback_port=9100), interactive=True,
        )
        assert provider.context.redirect_handler is not _failclosed_redirect
        assert provider.context.storage.strict is False
        assert str(provider.context.client_metadata.redirect_uris[0]) == (
            "http://127.0.0.1:9100/callback"
        )

    async def test_scopes_joined_into_metadata(self):
        provider = build_oauth_provider(
            "remote", "https://mcp.example.com/mcp",
            OAuthConfig(type="oauth", scopes=["mcp:read", "mcp:write"]),
            interactive=False,
        )
        assert provider.context.client_metadata.scope == "mcp:read mcp:write"

    async def test_failclosed_handlers_raise(self):
        with pytest.raises(FailClosedReauth):
            await _failclosed_redirect("https://auth.example/authorize")
        with pytest.raises(FailClosedReauth):
            await _failclosed_callback()

    async def test_token_expiry_computed_from_obtained_at(self):
        store = FileTokenStorage("remote")
        await store.set_tokens(_token())  # expires_in=3600
        expiry = store.token_expiry()
        assert expiry is not None
        assert abs(expiry - (time.time() + 3600)) < 60

    async def test_token_expiry_none_without_token(self):
        assert FileTokenStorage("nobody").token_expiry() is None

    async def test_provider_restores_token_expiry(self):
        store = FileTokenStorage("remote", server_url="https://mcp.example.com/mcp")
        await store.set_tokens(_token())
        provider = build_oauth_provider(
            "remote", "https://mcp.example.com/mcp", OAuthConfig(type="oauth"),
            interactive=False,
        )
        assert provider.context.token_expiry_time is not None

    async def test_sdk_token_expiry_seam_still_exists(self):
        """Canary: N2 re-seats provider.context.token_expiry_time because the
        SDK drops expiry on load. If an `mcp` upgrade removes this seam, fail
        loudly HERE (at dependency-bump time) rather than silently losing
        unattended refresh. If this breaks, re-verify build_oauth_provider and
        the silent-refresh integration test against the new SDK."""
        provider = build_oauth_provider(
            "remote", "https://mcp.example.com/mcp", OAuthConfig(type="oauth"),
            interactive=False,
        )
        assert hasattr(provider, "context"), "OAuthClientProvider.context removed"
        assert hasattr(provider.context, "token_expiry_time"), (
            "OAuthContext.token_expiry_time removed/renamed — N2 refresh seam broke"
        )
        assert hasattr(provider.context, "is_token_valid"), (
            "OAuthContext.is_token_valid removed — refresh/validity logic changed"
        )


@pytest.mark.regression
class TestListenerIsBoundBeforeTheBrowserOpens:
    """CI (macOS runners): the redirect raced the bind. A provider that redirects instantly
    must find the listener already bound."""

    async def test_redirect_delivered_the_moment_the_browser_opens(self, monkeypatch):
        from gatehouse.tollbooth import oauth

        port = _free_port()
        conns = []

        def instant_browser(_url):
            # The "browser" connects to the redirect target BEFORE open() returns — a
            # deterministic stand-in for a provider that redirects instantly. If nothing is
            # listening yet this raises ConnectionRefusedError right here.
            conn = socket.create_connection(("127.0.0.1", port), timeout=2)
            conn.sendall(b"GET /callback?code=c0de&state=s1 HTTP/1.0\r\n\r\n")
            conns.append(conn)

        monkeypatch.setattr(oauth.webbrowser, "open", instant_browser)
        auth = oauth._LoopbackAuth(port, callback_timeout=3)
        try:
            await auth.redirect("https://idp.example/authorize?state=s1&x=1")
            assert await auth.callback() == ("c0de", "s1")
        finally:
            for conn in conns:
                conn.close()

    async def test_port_in_use_fails_before_any_browser_opens(self, monkeypatch):
        import socket

        from gatehouse.tollbooth import oauth

        opened = []
        monkeypatch.setattr(oauth.webbrowser, "open", opened.append)
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen()
            auth = oauth._LoopbackAuth(busy.getsockname()[1])
            with pytest.raises(OAuthFlowError, match="cannot listen"):
                await auth.redirect("https://idp.example/authorize?state=s1")
        assert opened == []


@pytest.mark.regression
def test_loopback_listener_never_resolves_its_own_name(monkeypatch):
    """HTTPServer's bind does a reverse-DNS lookup before it listens; on macOS runners that
    stalled long enough for the redirect to be refused. The listener must not do it."""
    from gatehouse.tollbooth import oauth

    def no_dns(*_a, **_k):
        raise AssertionError("loopback listener did a DNS lookup")

    monkeypatch.setattr(socket, "getfqdn", no_dns)
    server = oauth._LoopbackServer("s", _free_port())
    server.server.server_close()

#!/usr/bin/env python3
"""Small self-hosted cookie auth service shared by primary and recovery ingress."""

import base64
import hashlib
import hmac
import html
import http.server
import json
import os
import secrets
import subprocess
import threading
import time
import urllib.parse
from pathlib import Path
from http import HTTPStatus

import access_control
import login_limit
import sso_settings
import sso_ui


HOST = os.environ.get("GPTADMIN_COOKIE_AUTH_HOST", "127.0.0.1")
PORT = int(os.environ.get("GPTADMIN_COOKIE_AUTH_PORT", "18991"))
HTPASSWD = os.environ.get("GPTADMIN_COOKIE_AUTH_HTPASSWD", "/data/auth-users")
SECRET_FILE = os.environ.get("GPTADMIN_COOKIE_AUTH_SECRET_FILE", "/data/auth-secret")
COOKIE_NAME = os.environ.get("GPTADMIN_COOKIE_AUTH_COOKIE", "gptadmin_auth")
COOKIE_DOMAIN = os.environ.get("GPTADMIN_COOKIE_AUTH_DOMAIN", ".bezrabotnyi.com")
SESSION_TTL = int(os.environ.get("GPTADMIN_COOKIE_AUTH_TTL", str(30 * 24 * 3600)))
PASSKEYS_ENABLED = os.environ.get("GPTADMIN_COOKIE_AUTH_PASSKEYS_ENABLED", "0") == "1"
CSRF_COOKIE = "__Host-gptadmin-csrf"
CSRF_COOKIE_PREFIX = CSRF_COOKIE + "-"
CEREMONY_COOKIE = "__Host-gptadmin-ceremony"
CSRF_TTL = 10 * 60
MAX_JSON_BODY = 64 * 1024
DEFAULT_REDIRECT = os.environ.get(
    "GPTADMIN_COOKIE_AUTH_DEFAULT_REDIRECT", "https://bezrabotnyi.com/"
)
LOGIN_FRAGMENT_SCRIPT = """function redirectWithLoginFragment(target) {
  const destination = new URL(target, location.href);
  if (!destination.href.includes('#') && location.hash) destination.hash = location.hash;
  return destination.href;
}"""
ACCESS_DB = os.environ.get(
    "GPTADMIN_COOKIE_AUTH_ACCESS_DB", "/var/lib/gptadmin-cookie-auth/access.sqlite3"
)
SITE_CATALOG_FILE = os.environ.get("GPTADMIN_COOKIE_AUTH_SITE_CATALOG", "/app/sites.json")
# Written back by server-44 once its copy of the password file equals the live one.
SYNC_RECEIPT = os.path.join(os.path.dirname(ACCESS_DB), "htpasswd-sync.receipt")
ADMIN_ENABLED = os.environ.get("GPTADMIN_COOKIE_AUTH_ADMIN_ENABLED", "1") == "1"
INVITE_SETUP_ENABLED = os.environ.get("GPTADMIN_COOKIE_AUTH_INVITE_SETUP_ENABLED", "1") == "1"
SERVICE_GRANT_CORE = os.environ.get("SSO_SERVICE_GRANTS_CORE", "/app/service-grants")
SERVICE_GRANT_OWNER = os.environ.get("SSO_SERVICE_GRANTS_OWNER", "")
SERVICE_GRANT_TRUSTED_PEERS = frozenset(filter(None, os.environ.get("SSO_SERVICE_GRANTS_TRUSTED_PEERS", "").split(",")))
SERVICE_GRANT_SLOTS = threading.BoundedSemaphore(4)
LOGIN_PROXIES = frozenset(filter(None, os.environ.get(
    "GPTADMIN_COOKIE_AUTH_LOGIN_PROXIES",
    "192.168.2.100,192.168.2.1,192.168.2.5,192.168.2.75,192.168.2.101",
).split(",")))
LOGIN_ATTEMPTS = login_limit.AttemptStore()
# one writer of the mounted password file at a time; parallel changes would restore stale copies
HTPASSWD_LOCK = threading.Lock()


def read_site_catalog() -> list[str]:
    with open(SITE_CATALOG_FILE, "r", encoding="utf-8") as catalog_file:
        value = json.load(catalog_file)
    if not isinstance(value, list):
        raise RuntimeError("invalid SSO site catalog")
    return [str(host) for host in value]


def read_secret() -> bytes:
    """Read the signing secret and fail closed when it is absent or empty."""
    with open(SECRET_FILE, "rb") as secret_file:
        secret = secret_file.read().strip()
    if not secret:
        raise RuntimeError(f"empty auth secret: {SECRET_FILE}")
    return secret


def read_users() -> dict[str, str]:
    """Read legacy hashes and stable managed-account fingerprints for passkey binding."""
    users: dict[str, str] = {}
    with open(HTPASSWD, "r", encoding="utf-8") as users_file:
        for line in users_file:
            line = line.strip()
            if not line or ":" not in line:
                continue
            user, hashed = line.split(":", 1)
            users[user] = hashed
    try:
        users.update(access_control.managed_password_hashes(ACCESS_DB))
    except Exception:
        # The persistent account DB is created before the service starts. This
        # also lets bootstrap read the legacy file before the first DB exists.
        pass
    return users


def verify_apr1(password: str, stored: str) -> bool:
    """Verify Apache's APR1-MD5 htpasswd format using OpenSSL."""
    try:
        salt = stored.split("$")[2]
    except (IndexError, AttributeError):
        return False
    result = subprocess.run(
        ["openssl", "passwd", "-apr1", "-salt", salt, "-stdin"],
        input=(password + "\n").encode(),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=3,
        check=False,
    )
    candidate = result.stdout.decode().strip()
    return hmac.compare_digest(candidate, stored)


def authenticate_password(username: str, password: str) -> str | None:
    """Verify an active managed account or the single legacy super-admin."""
    username = username.strip()
    users = read_users()
    if not username and users:
        username = next(iter(users))
    try:
        account = access_control.get_user(ACCESS_DB, username)
    except Exception:
        print("[auth] account store unavailable", flush=True)
        return None
    if not account or account["status"] != "active":
        return None
    if not account["legacy"]:
        if not account["password_salt"] or not account["password_hash"]:
            return None
        return username if access_control.verify_password(
            password, account["password_salt"], account["password_hash"]
        ) else None
    stored = users.get(username)
    if not stored:
        return None
    if stored.startswith("$apr1$"):
        return username if verify_apr1(password, stored) else None
    # Preserve the deployed SHA-crypt/bcrypt compatibility while the
    # canonical template catches up with the runtime.
    try:
        import crypt
        candidate = crypt.crypt(password, stored)
        return username if candidate and hmac.compare_digest(candidate, stored) else None
    except Exception:
        return None


def verify_password(username: str, password: str) -> bool:
    """Verify a login against the synchronized htpasswd file."""
    return authenticate_password(username, password) is not None


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def sign(payload: bytes) -> str:
    return b64(hmac.new(read_secret(), payload, hashlib.sha256).digest())


def make_token(username: str) -> str:
    expires = int(time.time()) + SESSION_TTL
    nonce = secrets.token_urlsafe(12)
    payload = json.dumps(
        {"u": username, "e": expires, "n": nonce}, separators=(",", ":")
    ).encode()
    body = b64(payload)
    return body + "." + sign(body.encode())


def check_token(token: str) -> str | None:
    try:
        body, signature = token.split(".", 1)
        if not hmac.compare_digest(sign(body.encode()), signature):
            return None
        data = json.loads(unb64(body))
        if int(data.get("e", 0)) < int(time.time()):
            return None
        return data.get("u") or "user"
    except (TypeError, ValueError, KeyError, json.JSONDecodeError, RuntimeError):
        return None


def parse_cookie(header: str) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for part in (header or "").split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            cookies[key.strip()] = value.strip()
    return cookies


def csrf_cookie_name_for_page() -> str:
    """Give each open auth page its own CSRF cookie so tabs do not invalidate each other."""
    return CSRF_COOKIE_PREFIX + secrets.token_urlsafe(12)


def valid_csrf_cookie_name(value: str) -> bool:
    if value == CSRF_COOKIE:
        return True  # Keep already-open pages from before a rolling deploy working.
    if not value.startswith(CSRF_COOKIE_PREFIX):
        return False
    suffix = value[len(CSRF_COOKIE_PREFIX):]
    return 16 <= len(suffix) <= 64 and all(ch.isalnum() or ch in "-_" for ch in suffix)


def safe_rd(redirect: str) -> str:
    """Allow redirects only within the managed domain or to a relative path."""
    if not redirect:
        return DEFAULT_REDIRECT
    try:
        parsed = urllib.parse.urlparse(redirect)
        host = (parsed.hostname or "").lower()
        if parsed.scheme in ("https", "http") and (
            host == "bezrabotnyi.com" or host.endswith(".bezrabotnyi.com")
        ):
            return redirect
        if redirect.startswith("/") and not redirect.startswith("//") and "\\" not in redirect:
            return redirect
    except ValueError:
        pass
    return DEFAULT_REDIRECT


def requested_address(query: str) -> str:
    """The rd of a login link. nginx sends it as typed, so an address that is not
    escaped owns the rest of the query, its own "&" and "%" included."""
    _, found, raw = ("&" + query).partition("&rd=")
    if found and raw.startswith(("https://", "http://")):
        return raw
    return urllib.parse.parse_qs(query).get("rd", [""])[0]


def passkeys_module():
    if not PASSKEYS_ENABLED:
        return None
    try:
        import passkeys
        passkeys.webauthn_api()
        return passkeys
    except Exception:
        return None


def account_id(account: dict) -> str:
    """One incarnation of an account: the legacy owner is seeded once, a managed account is its creation time."""
    return "legacy" if account["legacy"] else str(account["created_at"])


def active_account(username: str) -> dict | None:
    """The account row when it is active; None when it is not or the store cannot be read."""
    try:
        account = access_control.get_user(ACCESS_DB, username)
    except Exception:
        return None
    return account if account and account["status"] == "active" else None


def current_generation(module, username: str) -> bytes | None:
    """Generation of the account's current incarnation; None when it may not sign in.

    Keys still bound to the account's current password (the binding before 30.12.2026)
    are moved to the account first, so a password change never strands them.
    """
    account = active_account(username)
    if not account:
        return None
    secret = read_secret()
    try:
        module.rebind_password_bound_keys(
            secret, {username: read_users().get(username, "")}, {username: account_id(account)}
        )
    except Exception:
        pass
    return module.account_generation(secret, username, account_id(account))


def movable_keys_moved(module, username: str) -> bool:
    """True when a password write can not strand a key of this account: its keys belong to the
    account already, or there are none. False: the store or the password file could not be read,
    or the move failed - the password must not change until that is resolved."""
    if not PASSKEYS_ENABLED:
        return True  # no passkeys here: a password write can not strand one
    account = active_account(username)
    if not account:
        return True  # no active account: the write itself is refused elsewhere
    if module is None:
        return False  # enabled but broken: the keys can not be checked, so change nothing
    try:
        if not module.has_credentials(username):
            return True
    except Exception:
        return False
    current_hash = read_users().get(username, "")
    if not current_hash:
        return False
    try:
        module.rebind_password_bound_keys(
            read_secret(), {username: current_hash}, {username: account_id(account)}
        )
    except Exception:
        return False
    return True


def passkey_refusal_reason(module, username: str, stored_generation: bytes, confirmed: bool = True) -> str:
    """Why a stored key no longer matches its account. Only a confirmed dead key gets 'stale':
    the page then tells the device to forget it. A key that can still be moved, an account whose
    state could not be read, or a generation that could not be checked, never counts as dead."""
    try:
        account = access_control.get_user(ACCESS_DB, username)
        current_hash = read_users().get(username, "")
    except Exception:
        return "unavailable"
    if not account or account["status"] != "active":
        return "disabled"
    if not confirmed or not current_hash:
        return "unavailable"
    still_movable = module.password_generation(read_secret(), username, current_hash)
    return "unavailable" if hmac.compare_digest(still_movable, stored_generation) else "stale"


def rebind_passkeys(users: dict[str, str]) -> int:
    """At start: move every active account's keys still bound to its password. Returns how many moved."""
    module = passkeys_module()
    if module is None:
        return 0
    accounts = {}
    for username in users:
        account = active_account(username)
        if account:
            accounts[username] = account_id(account)
    try:
        return module.rebind_password_bound_keys(read_secret(), users, accounts)
    except Exception:
        print("[auth] passkey rebind skipped: store unavailable", flush=True)
        return 0


def invite_link(token: str) -> str:
    return "https://auth.bezrabotnyi.com/invite#token=" + urllib.parse.quote(token, safe="-_")


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "gptadmin-cookie-auth/1.0"

    def log_message(self, fmt: str, *args: object) -> None:
        message = fmt % args
        if self.path.startswith("/invite"):
            message = message.replace(self.path, "/invite")
        print(
            "%s - - [%s] %s"
            % (self.client_address[0], self.log_date_time_string(), message),
            flush=True,
        )

    def current_user(self) -> str | None:
        cookies = parse_cookie(self.headers.get("Cookie", ""))
        username = check_token(cookies.get(COOKIE_NAME, ""))
        if not username:
            return None
        try:
            account = access_control.get_user(ACCESS_DB, username)
        except Exception:
            return None
        return username if account and account["status"] == "active" else None

    def _security_headers(self, nonce: str | None = None) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        # same-origin, а НЕ no-referrer: браузер при no-referrer обнуляет
        # Origin у классической навигационной POST-формы (Fetch: origin
        # навигации берётся из referrer'а, при no-referrer он opaque → null).
        # Тогда /invite и /admin отбивали бы форму заголовком
        # {"error":"request rejected"} — установка пароля и управление
        # доступом в браузере были невозможны. same-origin не утекает
        # referrer на другие сайты (CSP здесь и так default-src 'none'),
        # но Origin остаётся настоящим и проверка CSRF работает.
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Frame-Options", "DENY")
        if nonce:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; "
                f"script-src 'nonce-{nonce}'; "
                "style-src 'unsafe-inline'; connect-src 'self'; "
                "form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
            )

    def _send_json(self, status: int, value: dict[str, object], headers=()) -> None:
        body = json.dumps(value, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self._security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for name, header_value in headers:
            self.send_header(name, header_value)
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, object] | None:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            return None
        if length < 1 or length > MAX_JSON_BODY:
            return None
        try:
            value = json.loads(self.rfile.read(length))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        return value if isinstance(value, dict) else None

    def _require_passkey_write(self) -> bool:
        origin = self.headers.get("Origin", "")
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        cookies = parse_cookie(self.headers.get("Cookie", ""))
        csrf_cookie_name = self.headers.get("X-CSRF-Cookie-Name", CSRF_COOKIE)
        csrf_cookie = (
            cookies.get(csrf_cookie_name, "")
            if valid_csrf_cookie_name(csrf_cookie_name)
            else ""
        )
        csrf_header = self.headers.get("X-CSRF-Token", "")
        if (
            origin != "https://auth.bezrabotnyi.com"
            or content_type != "application/json"
            or not csrf_cookie
            or not hmac.compare_digest(csrf_cookie, csrf_header)
        ):
            self._send_json(403, {"error": "request rejected"})
            return False
        return True

    def _send_html(
        self,
        body: str,
        *,
        csrf: str,
        nonce: str,
        csrf_cookie_name: str = CSRF_COOKIE,
        status: int = 200,
    ) -> None:
        encoded = body.encode("utf-8")
        self.send_response(status)
        self._security_headers(nonce)
        self.send_header(
            "Set-Cookie",
            f"{csrf_cookie_name}={csrf}; Path=/; Max-Age={CSRF_TTL}; Secure; HttpOnly; SameSite=Strict",
        )
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    @staticmethod
    def _clear_ceremony_cookie() -> tuple[str, str]:
        return (
            "Set-Cookie",
            f"{CEREMONY_COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict",
        )

    def _ceremony_id(self) -> str:
        return parse_cookie(self.headers.get("Cookie", "")).get(CEREMONY_COOKIE, "")

    def _csrf_value(self) -> str:
        value = secrets.token_urlsafe(32)
        return value

    def _form_data(self):
        if self.headers.get("Origin", "") != "https://auth.bezrabotnyi.com":
            return None
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/x-www-form-urlencoded":
            return None
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            return None
        if length < 1 or length > MAX_JSON_BODY:
            return None
        try:
            data = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True)
        except UnicodeDecodeError:
            return None
        cookies = parse_cookie(self.headers.get("Cookie", ""))
        cookie_name = data.get("csrf_cookie_name", [""])[0]
        csrf_cookie = cookies.get(cookie_name, "") if valid_csrf_cookie_name(cookie_name) else ""
        csrf_form = data.get("csrf", [""])[0]
        if not csrf_cookie or not hmac.compare_digest(csrf_cookie, csrf_form):
            return None
        return data

    def _admin_user(self) -> str | None:
        if not ADMIN_ENABLED:
            return None
        user = self.current_user()
        try:
            return user if user and access_control.is_admin(ACCESS_DB, user) else None
        except Exception:
            return None

    def _admin_page(self, message: str = "", invite_url: str = "", status: int = 200) -> None:
        admin = self._admin_user()
        if not admin:
            user = self.current_user()
            if not user:
                self.send_response(HTTPStatus.FOUND)
                self.send_header("Location", "/login?rd=" + urllib.parse.quote(
                    "https://auth.bezrabotnyi.com/admin", safe=""
                ))
                self.end_headers()
                return
            self.send_response(HTTPStatus.FORBIDDEN)
            self._security_headers()
            self.end_headers()
            return

        sites = access_control.list_sites(ACCESS_DB)
        users = access_control.list_users(ACCESS_DB)
        password_hints = access_control.list_password_hints(ACCESS_DB)
        managed_users = [account for account in users if not account["is_admin"]]
        active_count = sum(account["status"] == "active" for account in managed_users)
        pending_count = sum(account["status"] == "pending" for account in managed_users)
        nonce, csrf_name, csrf = secrets.token_urlsafe(18), csrf_cookie_name_for_page(), self._csrf_value()

        def site_picker(selected_sites: set[str] | None = None) -> str:
            selected = selected_sites or set()
            items = "".join(
                '<label class="site-option" data-site-option data-site-name="'
                + html.escape(site.lower(), quote=True)
                + '"><input type="checkbox" name="sites" value="'
                + html.escape(site, quote=True)
                + ('" checked>' if site in selected else '">')
                + '<span class="site-check" aria-hidden="true"></span><span class="site-copy"><strong>'
                + html.escape(site)
                + '</strong><small>Доступ через SSO</small></span></label>'
                for site in sites
            )
            return (
                '<div class="site-picker" data-site-picker>'
                '<div class="site-picker-head">'
                '<label class="search-field"><span class="sr-only">Найти сайт</span>'
                '<input type="search" data-site-search placeholder="Найти сайт по адресу" autocomplete="off"></label>'
                '<div class="picker-actions"><span data-selected-count>'
                + str(len(selected))
                + ' выбрано</span><button class="text-button" type="button" data-site-all>Выбрать все</button>'
                '<button class="text-button muted" type="button" data-site-clear>Очистить</button></div></div>'
                '<div class="site-grid" data-site-list>'
                + items
                + '</div><p class="field-hint">Неотмеченные сайты для пользователя закрыты.</p></div>'
            )

        cards = []
        for account in users:
            raw_name = account["display_name"] or account["username"]
            name = html.escape(raw_name)
            login = html.escape(account["username"], quote=True)
            initial = html.escape(raw_name[:1].upper())
            password_hint = password_hints.get(account["username"], "")
            password_hint_html = (
                '<p class="account-summary">Подсказка: ' + html.escape(password_hint) + '</p>'
                if password_hint else ""
            )
            if account["is_admin"]:
                cards.append(
                    '<article class="account-card owner-card" data-account-card data-account-search="'
                    + html.escape((raw_name + " " + account["username"]).lower(), quote=True)
                    + '"><div class="account-identity"><span class="avatar owner-avatar">'
                    + initial
                    + '</span><div><h3>'
                    + name
                    + '</h3><p>@'
                    + login
                    + '</p></div><span class="status-badge admin-badge">Суперадминистратор</span></div>'
                    '<div class="owner-note"><span class="owner-check">✓</span><span><strong>Полный доступ</strong>'
                    '<small>Все сайты SSO и настройки доступа</small></span></div>'
                    + password_hint_html + '</article>'
                )
                continue

            selected = set(account["sites"])
            status_values = (
                (("pending", "Ожидает установки пароля"), ("disabled", "Отключён"))
                if account["status"] == "pending"
                else (("active", "Активен"), ("disabled", "Отключён"))
            )
            status_options = "".join(
                '<option value="' + key + '"'
                + (" selected" if account["status"] == key else "")
                + ">"
                + label
                + "</option>"
                for key, label in status_values
            )
            status_labels = {
                "pending": ("Ожидает настройки", "pending-badge"),
                "active": ("Активен", "active-badge"),
                "disabled": ("Отключён", "disabled-badge"),
            }
            badge_text, badge_class = status_labels.get(account["status"], ("Неизвестно", "disabled-badge"))
            reset_html = (
                '<form method="post" action="/admin" class="reset-form">'
                '<input type="hidden" name="csrf" value="__CSRF__"><input type="hidden" name="csrf_cookie_name" value="__CSRF_NAME__">'
                '<input type="hidden" name="action" value="reset"><input type="hidden" name="username" value="'
                + login
                + '"><button class="text-button" type="submit">Отправить ссылку для нового пароля</button>'
                '<span class="field-hint">Одноразовая ссылка: пользователь сам задаст новый пароль.</span></form>'
                if account["status"] == "active" else ""
            )
            cards.append(
                '<article class="account-card" data-account-card data-account-search="'
                + html.escape((raw_name + " " + account["username"]).lower(), quote=True)
                + '"><div class="account-identity"><span class="avatar">'
                + initial
                + '</span><div class="account-title"><h3>'
                + name
                + '</h3><p>@'
                + login
                + '</p></div><span class="status-badge '
                + badge_class
                + '">'
                + badge_text
                + '</span></div>'
                + password_hint_html
                + '<div class="account-summary"><span class="grant-dot"></span><span>'
                + str(len(selected))
                + " из "
                + str(len(sites))
                + ' сайтов доступно</span><details class="access-details"><summary>Настроить доступ</summary>'
                '<form method="post" action="/admin" class="access-form">'
                '<input type="hidden" name="csrf" value="__CSRF__"><input type="hidden" name="csrf_cookie_name" value="__CSRF_NAME__">'
                '<input type="hidden" name="action" value="update"><input type="hidden" name="username" value="'
                + login
                + '"><label class="status-field"><span>Состояние учётной записи</span><select name="status">'
                + status_options
                + '</select></label><fieldset class="site-fieldset"><legend>Разрешённые сайты</legend>'
                + site_picker(selected)
                + '</fieldset><div class="form-footer"><span class="field-hint">Изменения применяются сразу после сохранения.</span>'
                '<button class="primary-button" type="submit">Сохранить изменения</button></div></form>'
                + reset_html
                + '</details></div></article>'
            )

        message_html = sso_ui.notice(message, error=status >= 400)
        invite_html = ""
        if invite_url:
            invite_html = (
                '<section class="invite-card" aria-labelledby="invite-title"><div class="invite-icon">↗</div>'
                '<div class="invite-copy"><p class="eyebrow">Доступ подготовлен</p><h2 id="invite-title">Ссылка для установки пароля</h2>'
                '<p>Передайте её пользователю. Ссылка действует 24 часа и сработает один раз.</p>'
                '<div class="invite-link-row"><input id="invite-link" readonly aria-label="Одноразовая ссылка" value="'
                + html.escape(invite_url, quote=True)
                + '"><button id="copy-link" class="primary-button" type="button">Скопировать ссылку</button></div></div></section>'
            )

        content = """  <section class="stats" aria-label="Сводка доступа">
    <article class="stat-card"><div class="stat-top"><span>Пользователи</span><span class="stat-icon">♙</span></div><strong class="stat-value">__USER_COUNT__</strong><small class="stat-caption">обычные учётные записи</small></article>
    <article class="stat-card"><div class="stat-top"><span>Активны</span><span class="stat-icon">✓</span></div><strong class="stat-value">__ACTIVE_COUNT__</strong><small class="stat-caption">могут войти в систему</small></article>
    <article class="stat-card"><div class="stat-top"><span>Ожидают настройки</span><span class="stat-icon">…</span></div><strong class="stat-value">__PENDING_COUNT__</strong><small class="stat-caption">ещё не установили пароль</small></article>
    <article class="stat-card"><div class="stat-top"><span>Сайты SSO</span><span class="stat-icon">◎</span></div><strong class="stat-value">__SITE_COUNT__</strong><small class="stat-caption">доступны для назначения</small></article>
  </section>
  __MESSAGE__
  __INVITE__
  <div class="content-grid">
    <section class="panel create-panel" id="new-user">
      <div class="panel-heading"><p class="eyebrow">Приглашение</p><h2>Добавить пользователя</h2><p>Пользователь сам задаст пароль по защищённой ссылке.</p></div>
      <form method="post" action="/admin" class="create-form">
        <input type="hidden" name="csrf" value="__CSRF__"><input type="hidden" name="csrf_cookie_name" value="__CSRF_NAME__"><input type="hidden" name="action" value="create">
        <div class="form-fields"><label class="text-field"><span>Логин</span><input name="username" required maxlength="64" pattern="[A-Za-z0-9][A-Za-z0-9._-]*" autocomplete="off" placeholder="например, oleg.petrov"></label>
        <label class="text-field"><span>Имя пользователя</span><input name="display_name" required maxlength="100" placeholder="Олег Петров"></label></div>
        <fieldset class="site-fieldset"><legend>Разрешённые сайты</legend><div class="fieldset-label"><small>Можно выбрать несколько</small></div>__OPTIONS__</fieldset>
        <button class="primary-button create-submit" type="submit">Создать и получить ссылку</button>
      </form>
    </section>
    <section class="panel directory-panel" id="accounts">
      <div class="panel-heading"><p class="eyebrow">Каталог доступа</p><h2>Учётные записи</h2><p>Состояние пользователей и назначенные сайты.</p></div>
      <div class="directory-toolbar"><label class="search-field"><span class="sr-only">Найти пользователя</span><input type="search" id="user-search" placeholder="Найти по имени или логину" autocomplete="off"></label><span class="directory-count"><strong>__USER_COUNT__</strong> пользователей</span></div>
      <div class="account-list" id="account-list">__CARDS__<div class="empty-state" id="empty-state" hidden><strong>Ничего не найдено</strong>Измените запрос или очистите поиск.</div></div>
    </section>
  </div>
"""
        script = """<script nonce="__NONCE__">
for(const picker of document.querySelectorAll("[data-site-picker]")){
  const search=picker.querySelector("[data-site-search]");
  const items=[...picker.querySelectorAll("[data-site-option]")];
  const count=picker.querySelector("[data-selected-count]");
  const update=()=>{
    const term=(search.value||"").trim().toLocaleLowerCase();
    for(const item of items)item.hidden=!item.dataset.siteName.includes(term);
    count.textContent=picker.querySelectorAll("input[name=sites]:checked").length+" выбрано";
  };
  search.addEventListener("input",update);
  picker.querySelector("[data-site-all]").addEventListener("click",()=>{for(const item of items)item.querySelector("input").checked=true;update()});
  picker.querySelector("[data-site-clear]").addEventListener("click",()=>{for(const item of items)item.querySelector("input").checked=false;update()});
  picker.addEventListener("change",update);
}
const userSearch=document.getElementById("user-search");
const accounts=[...document.querySelectorAll("[data-account-card]")];
const emptyState=document.getElementById("empty-state");
const updateAccounts=()=>{
  const term=(userSearch.value||"").trim().toLocaleLowerCase();
  let visible=0;
  for(const account of accounts){const show=account.dataset.accountSearch.includes(term);account.hidden=!show;if(show)visible++}
  emptyState.hidden=visible>0;
};
userSearch.addEventListener("input",updateAccounts);
const copyButton=document.getElementById("copy-link");
if(copyButton)copyButton.addEventListener("click",async()=>{
  const input=document.getElementById("invite-link");
  try{await navigator.clipboard.writeText(input.value);copyButton.textContent="Ссылка скопирована"}
  catch(error){input.focus();input.select();document.execCommand("copy");copyButton.textContent="Ссылка скопирована"}
});
</script>"""
        content = (
            content.replace("__USER_COUNT__", str(len(managed_users)))
            .replace("__ACTIVE_COUNT__", str(active_count))
            .replace("__PENDING_COUNT__", str(pending_count))
            .replace("__SITE_COUNT__", str(len(sites)))
            .replace("__MESSAGE__", message_html)
            .replace("__OPTIONS__", site_picker())
            # the cards carry forms of their own: they go in before the tokens are filled in
            .replace("__INVITE__", invite_html)
            .replace("__CARDS__", "".join(cards) or '<div class="empty-state"><strong>Пока нет пользователей</strong>Создайте первую учётную запись в форме слева.</div>')
            .replace("__CSRF__", csrf)
            .replace("__CSRF_NAME__", csrf_name)
        )
        page = sso_ui.frame(
            "/admin", "Пользователи и доступ", content, username=admin, is_admin=True,
            eyebrow="Администрирование SSO",
            intro="Создавайте учётные записи и решайте, к каким сайтам компании у них будет доступ.",
            hero_extra='<div class="hero-policy"><strong>🔒 Доступ закрыт по умолчанию</strong>'
                       '<span>Каждое разрешение проверяется при входе на сайт.</span></div>',
            script=script.replace("__NONCE__", nonce),
        )
        self._send_html(page, csrf=csrf, nonce=nonce, csrf_cookie_name=csrf_name, status=status)

    def _invite_page(
        self, message: str = "", success: bool = False, status: int = 200, token: str = ""
    ) -> None:
        csrf, csrf_name, nonce = self._csrf_value(), csrf_cookie_name_for_page(), secrets.token_urlsafe(18)
        if not INVITE_SETUP_ENABLED and not success:
            body = sso_ui.frame(
                "/invite", "Установка пароля временно недоступна",
                sso_ui.notice("Откройте ссылку на основном SSO.", error=True),
                compact=True, no_referrer=True,
                script=f'<script nonce="{nonce}">history.replaceState(null,"",location.pathname)</script>',
            )
            self._send_html(body, csrf=csrf, nonce=nonce, csrf_cookie_name=csrf_name, status=503)
            return
        try:
            invite = access_control.invite_info(ACCESS_DB, token) if token else None
        except Exception:
            invite = None
        if success:
            content = '<p class="panel-copy">Пароль установлен. Теперь можно войти.</p><a class="link" href="/login">Перейти ко входу</a>'
        elif invite or not token:
            token_value = html.escape(token, quote=True)
            content = (
                '<form id="invite-form" method="post" action="/invite">'
                f'<input id="invite-token" type="hidden" name="token" value="{token_value}">'
                f'<input type="hidden" name="csrf" value="{csrf}">'
                f'<input type="hidden" name="csrf_cookie_name" value="{csrf_name}">'
                '<div class="form-fields">'
                '<label class="text-field"><span>Пароль (не менее 12 символов)</span><input name="password" '
                'type="password" minlength="12" maxlength="1024" required autocomplete="new-password"></label>'
                '<label class="text-field"><span>Повторите пароль</span><input name="password_confirm" '
                'type="password" minlength="12" maxlength="1024" required autocomplete="new-password"></label></div>'
                '<div class="action-row"><button class="primary-button">Установить пароль</button></div></form>'
            )
        else:
            content = '<a class="link" href="/login">Перейти ко входу</a>'
            status = max(status, HTTPStatus.GONE)
        script = (
            '<script nonce="' + nonce + '">const t=new URLSearchParams(location.hash.slice(1)).get("token");'
            'history.replaceState(null,"",location.pathname);const f=document.getElementById("invite-form");'
            'if(f&&t)document.getElementById("invite-token").value=t;else if(f){f.hidden=true;'
            'const e=document.createElement("p");e.className="feedback";e.setAttribute("role","status");'
            'e.textContent="В ссылке нет кода приглашения.";f.before(e);}</script>'
            if not token else ""
        )
        panel = ('<section class="panel"><div class="panel-heading"><h2>Установка пароля</h2></div>'
                 f'<div class="panel-body">{content}</div></section>')
        body = sso_ui.frame(
            "/invite", "Задайте пароль", sso_ui.notice(message, error=status >= 400) + panel,
            eyebrow="Настройки входа", compact=True, script=script,
        )
        self._send_html(body, csrf=csrf, nonce=nonce, csrf_cookie_name=csrf_name, status=status)

    def _login_page(self, redirect: str, error: str = "") -> None:
        csrf = self._csrf_value()
        csrf_cookie_name = csrf_cookie_name_for_page()
        nonce = secrets.token_urlsafe(18)
        enabled = passkeys_module() is not None
        signed_in = self.current_user()
        user = html.escape(signed_in or "roomhacker", quote=True)
        account_copy = (
            f'<p class="panel-copy account-copy">Вы вошли как <strong>{user}</strong>.</p>' if signed_in else ""
        )
        redirect_json = (
            json.dumps(redirect).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
        )
        error_text = (
            "Слишком много попыток. Повторите через 15 минут или войдите с ключом."
            if error == "wait" else "Неверный логин или пароль"
        )
        error_html = sso_ui.notice(error_text, error=True) if error else ""
        intro = "Войдите с ключом доступа или паролем." if enabled else "Войдите с паролем."
        passkey_html = (
            '<button type="button" class="secondary-button passkey-login" id="passkey-login">'
            f'{sso_ui.LOCK_ICON} Войти с ключом</button>'
            if enabled else ""
        )
        passkey_link = '<span class="access-link"><a class="link" href="/passkeys">Добавить ключ входа</a></span>' if enabled else ""
        divider = '<div class="divider">или пароль</div>' if enabled else ""
        passkey_script = (
            """
async function loginWithPasskey(){
  const button=document.getElementById('passkey-login');
  const status=document.getElementById('passkey-status');
  button.disabled=true;status.textContent='Ожидаю подтверждение…';
  try{
    const start=await fetch('/passkey/auth/options',{method:'POST',credentials:'same-origin',
      headers:{'Content-Type':'application/json','X-CSRF-Token':CSRF,'X-CSRF-Cookie-Name':CSRF_COOKIE_NAME},body:'{}'});
    if(!start.ok)throw new Error('Вход по ключу сейчас недоступен');
    const options=await start.json();
    options.challenge=fromB64url(options.challenge);
    if(options.allowCredentials)for(const c of options.allowCredentials)c.id=fromB64url(c.id);
    const credential=await navigator.credentials.get({publicKey:options});
    if(!credential)throw new Error('Вход отменён');
    const result=await fetch('/passkey/auth/verify',{method:'POST',credentials:'same-origin',
      headers:{'Content-Type':'application/json','X-CSRF-Token':CSRF,'X-CSRF-Cookie-Name':CSRF_COOKIE_NAME},
      body:JSON.stringify({credential:credentialToJSON(credential)})});
    const answer=result.ok?{}:await result.json().catch(()=>({}));
    if(!result.ok){
      // A key the server no longer knows is removed from this device, so it stops offering it.
      if(answer.credential_id&&window.PublicKeyCredential&&PublicKeyCredential.signalUnknownCredential){
        try{await PublicKeyCredential.signalUnknownCredential({rpId:options.rpId,credentialId:answer.credential_id});}catch(e){}
      }
      throw new Error(answer.message||'Не удалось войти по ключу');
    }
    location.href=redirectWithLoginFragment(REDIRECT);
  }catch(e){status.textContent=e.message||'Не удалось войти по ключу';button.disabled=false;}
}
""" if enabled else ""
        )
        content = f'''{error_html}
<section class="panel">
  <div class="panel-heading"><h2>Вход в учётную запись</h2><p>{intro}</p></div>
  <div class="panel-body">
    {account_copy}{passkey_html}
    <p id="passkey-status" class="feedback" aria-live="polite"></p>
    {divider}
    <form class="login-form" method="post" action="/login">
      <div class="form-fields">
        <label class="text-field" for="username"><span>Логин</span><input id="username" name="username" autocomplete="username" value="{user}"></label>
        <label class="text-field" for="password"><span>Пароль</span><input id="password" name="password" type="password" autocomplete="current-password"></label>
      </div>
      <p id="enrollment-status" class="feedback" aria-live="polite"></p>
      <input id="redirect-path" type="hidden" name="rd" value="{html.escape(redirect, quote=True)}">
      <input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}">
      <input type="hidden" name="csrf_cookie_name" value="{html.escape(csrf_cookie_name, quote=True)}">
      <div class="action-row">
        <button class="primary-button password-submit" type="submit">Войти паролем</button>{passkey_link}
      </div>
    </form>
    <p class="field-hint">После входа вы останетесь авторизованы на сайтах *.bezrabotnyi.com.</p>
  </div>
</section>'''
        script = f'''<script nonce=\"{nonce}\">
const CSRF={json.dumps(csrf)}, CSRF_COOKIE_NAME={json.dumps(csrf_cookie_name)}, REDIRECT={redirect_json};
{LOGIN_FRAGMENT_SCRIPT}
const loginForm=document.querySelector('.login-form');
if(loginForm)loginForm.addEventListener('submit',async e=>{{
  e.preventDefault();
  const password=document.getElementById('password'),submit=loginForm.querySelector('.password-submit');
  const status=document.getElementById('enrollment-status');
  if(!password.value){{status.textContent='Введите пароль.';password.focus();return;}}
  submit.disabled=true;
  try{{
    const response=await fetch(loginForm.action,{{method:'POST',credentials:'same-origin',
      headers:{{'Content-Type':'application/x-www-form-urlencoded','X-SSS-Login':'1'}},
      body:new URLSearchParams(new FormData(loginForm))}});
    // A front-end limiter may answer with HTML; the status alone names the pause.
    let result={{}};try{{result=await response.json();}}catch(e){{}}
    if(!response.ok||!result.ok||typeof result.redirect!=='string'){{
      status.textContent=response.status===401?'Неверный логин или пароль.':response.status===429?'Слишком много попыток. Повторите через '+Math.ceil((result.retry_after||900)/60)+' мин. или войдите с ключом.':'Не удалось выполнить вход. Обновите страницу.';
      return;
    }}
    location.assign(redirectWithLoginFragment(result.redirect));
  }}catch(e){{status.textContent='Не удалось выполнить вход. Проверьте соединение.';}}
  finally{{submit.disabled=false;}}
}});
function fromB64url(v){{const s=v.replace(/-/g,'+').replace(/_/g,'/');const b=atob(s+'='.repeat((4-s.length%4)%4));return Uint8Array.from(b,c=>c.charCodeAt(0));}}
function toB64url(v){{return btoa(String.fromCharCode(...new Uint8Array(v))).replace(/=/g,'').replace(/\\+/g,'-').replace(/\\//g,'_');}}
function credentialToJSON(c){{const r=c.response;return {{id:c.id,rawId:toB64url(c.rawId),type:c.type,
 response:{{clientDataJSON:toB64url(r.clientDataJSON),authenticatorData:toB64url(r.authenticatorData),
 signature:toB64url(r.signature),userHandle:r.userHandle?toB64url(r.userHandle):null}},
 clientExtensionResults:c.getClientExtensionResults(),authenticatorAttachment:c.authenticatorAttachment}};}}
function registrationToJSON(c){{const r=c.response;return {{id:c.id,rawId:toB64url(c.rawId),type:c.type,
 response:{{clientDataJSON:toB64url(r.clientDataJSON),attestationObject:toB64url(r.attestationObject),
 transports:r.getTransports?r.getTransports():[]}},clientExtensionResults:c.getClientExtensionResults(),
 authenticatorAttachment:c.authenticatorAttachment}};}}
function passkeyDeviceLabel(){{
 const platform=((navigator.userAgentData&&navigator.userAgentData.platform)||navigator.platform||'').toLowerCase();
 if(platform.includes('mac'))return 'Mac';
 if(platform.includes('ipad'))return 'iPad';
 if(platform.includes('iphone'))return 'iPhone';
 if(platform.includes('android'))return 'Android';
 if(platform.includes('win'))return 'Windows';
 if(platform.includes('linux'))return 'Linux';
 return 'Устройство';
}}
function passkeyLogicalCores(){{
 const value=navigator.hardwareConcurrency;
 return Number.isInteger(value)&&value>0&&value<=256?value:null;
}}
{passkey_script}
const pb=document.getElementById('passkey-login');if(pb)pb.addEventListener('click',loginWithPasskey);
let pendingRegistrationOptions=null;
const addLink=document.querySelector('.access-link a');if(addLink)addLink.addEventListener('click',async e=>{{
  e.preventDefault();const password=document.getElementById('password');
  if(!password.value){{document.getElementById('enrollment-status').textContent='Введите пароль, чтобы добавить ключ входа.';password.focus();return;}}
  const status=document.getElementById('enrollment-status'),username=document.getElementById('username');
  addLink.setAttribute('aria-disabled','true');
  try{{
    if(!pendingRegistrationOptions){{
      status.textContent='Проверяю пароль…';
      const startResponse=await fetch('/passkey/register/options',{{method:'POST',credentials:'same-origin',
        headers:{{'Content-Type':'application/json','X-CSRF-Token':CSRF,'X-CSRF-Cookie-Name':CSRF_COOKIE_NAME}},
        body:JSON.stringify({{username:username.value,password:password.value,label:passkeyDeviceLabel(),logical_cores:passkeyLogicalCores()}})}});
      if(startResponse.status===401){{status.textContent='Неверный пароль';return;}}
      if(startResponse.status===429){{status.textContent='Слишком много попыток. Повторите через 15 минут.';return;}}
      if(!startResponse.ok)throw new Error('Не удалось начать регистрацию ключа');
      const start=await startResponse.json();
      start.options.challenge=fromB64url(start.options.challenge);
      start.options.user.id=fromB64url(start.options.user.id);
      for(const c of (start.options.excludeCredentials||[]))c.id=fromB64url(c.id);
      pendingRegistrationOptions=start.options;
      addLink.textContent='Продолжить с Touch ID';
      status.textContent='Пароль принят. Нажмите «Продолжить с Touch ID», затем подтвердите на устройстве.';
      return;
    }}
    const options=pendingRegistrationOptions;
    pendingRegistrationOptions=null;
    addLink.textContent='Добавить ключ входа';
    status.textContent='Подтвердите Touch ID или другой способ на этом устройстве…';
    // Invoke the WebAuthn API synchronously in this click handler. The server
    // options were prepared by the previous click so transient user activation
    // is not lost while waiting for network I/O.
    const createPromise=navigator.credentials.create({{publicKey:options}});
    const credential=await createPromise;
    if(!credential)throw new Error('Регистрация отменена');
    const finish=await fetch('/passkey/register/verify',{{method:'POST',credentials:'same-origin',
      headers:{{'Content-Type':'application/json','X-CSRF-Token':CSRF,'X-CSRF-Cookie-Name':CSRF_COOKIE_NAME}},
      body:JSON.stringify({{credential:registrationToJSON(credential)}})}});
    if(!finish.ok)throw new Error('Не удалось добавить ключ');
    password.value='';status.textContent='Ключ добавлен';location.assign(redirectWithLoginFragment(REDIRECT));
  }}catch(error){{
    if(error&&error.name==='NotAllowedError'){{
      pendingRegistrationOptions=null;addLink.textContent='Добавить ключ входа';
      status.textContent='Touch ID не подтвердил запрос или истёк таймаут. Нажмите «Добавить ключ входа», чтобы повторить.';
    }}else{{status.textContent=error.message||'Не удалось добавить ключ';}}
  }}
  finally{{addLink.removeAttribute('aria-disabled');}}
}});
</script>'''
        page = sso_ui.frame(
            "/login", "Войти в bezrabotnyi.com", content, username=signed_in or "",
            is_admin=bool(self._admin_user()) if signed_in else False,
            eyebrow="Единый вход", compact=True, script=script,
        )
        self._send_html(page, csrf=csrf, nonce=nonce, csrf_cookie_name=csrf_cookie_name)

    def _passkeys_page(self) -> None:
        user = self.current_user()
        if not user or user not in read_users():
            self.send_response(302)
            self._security_headers()
            self.send_header("Location", "/login?rd=%2Fpasskeys")
            self.end_headers()
            return
        module = passkeys_module()
        csrf = self._csrf_value()
        csrf_cookie_name = csrf_cookie_name_for_page()
        nonce = secrets.token_urlsafe(18)
        items = []
        load_error = False
        if module:
            try:
                generation = current_generation(module, user)
                items = [sso_ui.key_row(key) for key in module.list_credentials(user, generation)]
            except Exception:
                load_error = True

        if not module:
            rows = '<p class="panel-copy">Вход по ключу сейчас отключён на этом узле.</p>'
        elif load_error:
            rows = sso_ui.notice("Не удалось загрузить ключи. Обновите страницу.", error=True)
        elif items:
            rows = '<ul id="keys" class="key-list">' + "".join(items) + "</ul>"
        else:
            rows = '<div class="empty-state"><strong>Ключей пока нет</strong>Добавьте ключ на странице входа.</div>'
        add_key = (
            '<div class="action-row"><a class="secondary-button" href="/login">Добавить ключ входа</a></div>'
            if module else '<p><a class="link" href="/login">Вернуться ко входу</a></p>'
        )
        revoke = (
            '<section id="revoke-panel" class="panel" hidden>'
            '<div class="panel-heading"><h2>Удалить ключ</h2><p>Вход паролем останется доступен.</p></div>'
            '<div class="panel-body"><label class="text-field"><span>Пароль SSO для удаления ключа</span>'
            '<input id="revoke-password" type="password" autocomplete="current-password"></label>'
            '<p id="status" class="feedback" aria-live="polite"></p>'
            '<div class="action-row">'
            '<button type="button" class="primary-button" id="confirm-revoke">Удалить ключ</button>'
            '<button type="button" class="secondary-button" id="cancel-revoke">Отмена</button>'
            '</div></div></section>'
            if module else ""
        )
        content = (
            '<section class="panel"><div class="panel-heading"><h2>Ваши ключи</h2>'
            '<p>Устройства, с которых вы можете войти без пароля.</p></div>'
            f'<div class="panel-body">{rows}{add_key}</div></section>{revoke}'
        )
        script = (
            """
async function api(path,body){const r=await fetch(path,{method:'POST',credentials:'same-origin',
 headers:{'Content-Type':'application/json','X-CSRF-Token':CSRF,'X-CSRF-Cookie-Name':CSRF_COOKIE_NAME},body:JSON.stringify(body)});
 if(!r.ok)throw new Error('Операция не выполнена');return r.json();}
let revokeCredentialId='';
function revokeKey(id){
 revokeCredentialId=id;
 const panel=document.getElementById('revoke-panel'),password=document.getElementById('revoke-password');
 panel.hidden=false;password.value='';password.focus();
}
function cancelRevoke(){
 revokeCredentialId='';document.getElementById('revoke-password').value='';
 document.getElementById('revoke-panel').hidden=true;
}
async function confirmRevoke(){
 const password=document.getElementById('revoke-password'),button=document.getElementById('confirm-revoke');
 if(!revokeCredentialId||!password.value){document.getElementById('status').textContent='Введите пароль SSO';return;}
 button.disabled=true;
 try{await api('/passkey/revoke',{credential_id:revokeCredentialId,password:password.value});location.reload();}
 catch(e){document.getElementById('status').textContent=e.message;}
 finally{password.value='';button.disabled=false;}
}
""" if module else ""
        )
        script_html = f'''<script nonce=\"{nonce}\">const CSRF={json.dumps(csrf)}, CSRF_COOKIE_NAME={json.dumps(csrf_cookie_name)};
{script}
document.querySelectorAll('button.revoke').forEach(b=>b.addEventListener('click',()=>revokeKey(b.dataset.id)));
const cancel=document.getElementById('cancel-revoke');if(cancel)cancel.addEventListener('click',cancelRevoke);
const confirm=document.getElementById('confirm-revoke');if(confirm)confirm.addEventListener('click',confirmRevoke);
</script>'''
        page = sso_ui.frame(
            "/passkeys", "Ключи входа", content, username=user, is_admin=bool(self._admin_user()),
            eyebrow="Настройки входа", intro=f"Ключи для учётной записи {user}.",
            compact=True, script=script_html,
        )
        self._send_html(page, csrf=csrf, nonce=nonce, csrf_cookie_name=csrf_cookie_name)

    def _visitor(self) -> str:
        return login_limit.visitor_address(
            self.client_address[0], self.headers.get("X-Forwarded-For", ""), LOGIN_PROXIES
        )

    def _send_login_pause(self, wait: int) -> None:
        print("[auth] password attempts paused for %s" % self._visitor(), flush=True)
        self._send_json(
            429, {"ok": False, "error": "too many attempts", "retry_after": wait},
            headers=(("Retry-After", str(wait)),),
        )

    def _passkey_failure(self, status: int = 400, *, clear_ceremony: bool = False) -> None:
        headers = (self._clear_ceremony_cookie(),) if clear_ceremony else ()
        self._send_json(status, {"error": "passkey operation failed"}, headers)

    def _passkey_refusal(
        self, reason: str, credential_id: bytes | None = None, username: str = ""
    ) -> None:
        """Answer a refused key with a plain reason; the id goes out only for a key to forget."""
        print("[auth] passkey refused: %s%s" % (reason, " for " + username if username else ""), flush=True)
        self._send_json(
            sso_settings.REFUSAL_STATUS.get(reason, 400),
            sso_settings.refusal_body(reason, b64(credential_id) if credential_id is not None else ""),
            (self._clear_ceremony_cookie(),),
        )

    def _start_passkey_authentication(self, module, _data: dict[str, object]) -> None:
        api, *types = module.webauthn_api()
        user_verification = types[-1]
        transaction_id, challenge = module.create_challenge("authenticate", {})
        options = api.generate_authentication_options(
            rp_id=module.RP_ID,
            challenge=challenge,
            user_verification=user_verification.REQUIRED,
        )
        response = json.loads(api.options_to_json(options))
        cookie = (
            "Set-Cookie",
            f"{CEREMONY_COOKIE}={transaction_id}; Path=/; Max-Age={module.CHALLENGE_TTL_SECONDS}; "
            "Secure; HttpOnly; SameSite=Strict",
        )
        self._send_json(200, response, (cookie,))

    def _finish_passkey_authentication(self, module, data: dict[str, object]) -> None:
        state = module.consume_challenge(self._ceremony_id(), "authenticate")
        if not state:
            self._passkey_failure(clear_ceremony=True)
            return
        api, *_ = module.webauthn_api()
        credential = data.get("credential")
        if not isinstance(credential, dict) or not isinstance(credential.get("response"), dict):
            self._passkey_failure(clear_ceremony=True)
            return
        try:
            credential_id = api.base64url_to_bytes(str(credential.get("rawId", "")))
            stored = module.get_credential(credential_id)
            if not stored:
                self._passkey_refusal("unknown", credential_id)
                return
            username = stored["username"]
            generation = current_generation(module, username)
            stored = module.get_credential(credential_id)  # the move above may have re-bound it just now
            if not stored:
                self._passkey_refusal("unknown", credential_id, username)
                return
            if not generation or not hmac.compare_digest(generation, stored["generation"]):
                self._passkey_refusal(
                    passkey_refusal_reason(
                        module, username, stored["generation"], confirmed=bool(generation)
                    ),
                    credential_id,
                    username,
                )
                return
            response = credential["response"]
            user_handle = response.get("userHandle")
            if not isinstance(user_handle, str) or not hmac.compare_digest(
                api.base64url_to_bytes(user_handle), stored["user_handle"]
            ):
                self._passkey_refusal("handle", None, username)
                return
            verification = api.verify_authentication_response(
                credential=credential,
                expected_challenge=state["challenge"],
                expected_rp_id=module.RP_ID,
                expected_origin=module.ORIGIN,
                credential_public_key=stored["public_key"],
                credential_current_sign_count=stored["sign_count"],
                require_user_verification=True,
            )
            if verification.credential_id != stored["credential_id"]:
                self._passkey_refusal("signature", None, username)
                return
            latest = current_generation(module, username)
            if not latest or not hmac.compare_digest(latest, stored["generation"]):
                self._passkey_refusal(
                    passkey_refusal_reason(
                        module, username, stored["generation"], confirmed=bool(latest)
                    ),
                    credential_id,
                    username,
                )
                return
            if not module.record_success(
                credential_id, stored["sign_count"], verification.new_sign_count
            ):
                self._passkey_refusal("signature", None, username)
                return
            token = make_token(username)
            self._send_json(
                200,
                {"ok": True},
                (
                    self._clear_ceremony_cookie(),
                    (
                        "Set-Cookie",
                        f"{COOKIE_NAME}={token}; Domain={COOKIE_DOMAIN}; Path=/; "
                        f"Max-Age={SESSION_TTL}; Secure; HttpOnly; SameSite=Lax",
                    ),
                ),
            )
        except Exception:
            # Never log assertion bytes or library exception detail.
            print("[auth] passkey authentication rejected", flush=True)
            self._passkey_refusal("signature")

    def _start_passkey_registration(self, module, data: dict[str, object]) -> None:
        session_username = self.current_user()
        requested_username = data.get("username")
        if session_username:
            username = session_username
            if requested_username is not None and (
                not isinstance(requested_username, str)
                or requested_username.strip() != session_username
            ):
                self._passkey_failure(401)
                return
        elif isinstance(requested_username, str):
            username = requested_username.strip()
        else:
            username = ""
        password = data.get("password")
        label = data.get("label", "Устройство")
        logical_cores = data.get("logical_cores")
        user_agent = self.headers.get("User-Agent", "")
        if logical_cores is not None and (
            type(logical_cores) is not int or logical_cores < 1 or logical_cores > 256
        ):
            self._passkey_failure(400)
            return
        if len(user_agent) > 4096:
            self._passkey_failure(400)
            return
        if movable_keys_moved(module, username) is False:
            self._passkey_failure(503)  # the keys of this account could not be checked: touch nothing
            return
        generation = current_generation(module, username) if username else None
        if (
            not generation
            or not isinstance(password, str)
            or not isinstance(label, str)
        ):
            self._passkey_failure(401)
            return
        wait = LOGIN_ATTEMPTS.begin(self._visitor(), username)
        if wait:
            self._send_login_pause(wait)
            return
        if not verify_password(username, password):
            self._passkey_failure(401)
            return
        LOGIN_ATTEMPTS.succeed(self._visitor(), username)
        account = active_account(username)
        username = account["username"] if account else username  # the store's own spelling of the name
        label = " ".join(label.split())[:48] or "Passkey"
        if logical_cores is not None:
            suffix = f" · {logical_cores} ядер"
            label = label[: max(1, 48 - len(suffix))] + suffix
        user_handle, excluded = module.principal_for_registration(username, generation)
        api, attestation, attachment, selection, descriptor, resident_key, verification = (
            module.webauthn_api()
        )
        challenge_id, challenge = module.create_challenge(
            "register",
            {
                "username": username,
                "generation": generation,
                "user_handle": user_handle,
                "label": label,
                "user_agent": user_agent,
                "logical_cores": logical_cores,
            },
        )
        options = api.generate_registration_options(
            rp_id=module.RP_ID,
            rp_name="bezrabotnyi.com",
            user_name=username,
            user_display_name=username,
            user_id=user_handle,
            challenge=challenge,
            attestation=attestation.NONE,
            authenticator_selection=selection(
                authenticator_attachment=attachment.PLATFORM,
                resident_key=resident_key.REQUIRED,
                user_verification=verification.REQUIRED,
            ),
            exclude_credentials=[descriptor(id=value) for value in excluded],
        )
        body = {"options": json.loads(api.options_to_json(options))}
        cookie = (
            "Set-Cookie",
            f"{CEREMONY_COOKIE}={challenge_id}; Path=/; Max-Age={module.CHALLENGE_TTL_SECONDS}; "
            "Secure; HttpOnly; SameSite=Strict",
        )
        response_headers = [cookie]
        if not session_username:
            session_token = make_token(username)
            response_headers.append((
                "Set-Cookie",
                f"{COOKIE_NAME}={session_token}; Domain={COOKIE_DOMAIN}; Path=/; "
                f"Max-Age={SESSION_TTL}; Secure; HttpOnly; SameSite=Lax",
            ))
        self._send_json(200, body, tuple(response_headers))

    def _finish_passkey_registration(self, module, data: dict[str, object]) -> None:
        state = module.consume_challenge(self._ceremony_id(), "register")
        username = self.current_user()
        if not state or username != state.get("username"):
            self._passkey_failure(clear_ceremony=True)
            return
        credential = data.get("credential")
        if not isinstance(credential, dict):
            self._passkey_failure(clear_ceremony=True)
            return
        try:
            generation = current_generation(module, username)
            if not generation or not hmac.compare_digest(generation, state["generation"]):
                self._passkey_failure(clear_ceremony=True)
                return
            api, *_ = module.webauthn_api()
            verified = api.verify_registration_response(
                credential=credential,
                expected_challenge=state["challenge"],
                expected_rp_id=module.RP_ID,
                expected_origin=module.ORIGIN,
                require_user_verification=True,
            )
            if not verified.user_verified:
                self._passkey_failure(clear_ceremony=True)
                return
            latest = current_generation(module, username)
            if not latest or not hmac.compare_digest(latest, state["generation"]):
                self._passkey_failure(clear_ceremony=True)
                return
            saved = module.save_credential(
                credential_id=verified.credential_id,
                username=username,
                generation=state["generation"],
                user_handle=state["user_handle"],
                public_key=verified.credential_public_key,
                sign_count=verified.sign_count,
                label=state["label"],
                backed_up=verified.credential_backed_up,
                user_agent=state.get("user_agent", ""),
                logical_cores=state.get("logical_cores"),
            )
            if not saved:
                self._passkey_failure(clear_ceremony=True)
                return
            self._send_json(
                200, {"ok": True}, (self._clear_ceremony_cookie(),)
            )
        except Exception:
            print("[auth] passkey registration rejected", flush=True)
            self._passkey_failure(clear_ceremony=True)

    def _revoke_passkey(self, module, data: dict[str, object]) -> None:
        username = self.current_user()
        password = data.get("password")
        credential_text = data.get("credential_id")
        generation = current_generation(module, username) if username else None
        if (
            not generation
            or not isinstance(password, str)
            or not isinstance(credential_text, str)
        ):
            self._passkey_failure(401)
            return
        wait = LOGIN_ATTEMPTS.begin(self._visitor(), username)
        if wait:
            self._send_login_pause(wait)
            return
        if not verify_password(username, password):
            self._passkey_failure(401)
            return
        LOGIN_ATTEMPTS.succeed(self._visitor(), username)
        try:
            api, *_ = module.webauthn_api()
            credential_id = api.base64url_to_bytes(credential_text)
            if not module.revoke_credential(username, generation, credential_id):
                self._passkey_failure(404)
                return
            self._send_json(200, {"ok": True})
        except Exception:
            print("[auth] passkey revocation rejected", flush=True)
            self._passkey_failure()

    def _settings_page(self, message: str = "", status: int = 200, *, password_changed: bool = False) -> None:
        user = self.current_user()
        if not user:
            self.send_response(HTTPStatus.FOUND)
            self._security_headers()
            self.send_header("Location", "/login?rd=%2Fsettings")
            self.end_headers()
            return
        csrf, csrf_name, nonce = self._csrf_value(), csrf_cookie_name_for_page(), secrets.token_urlsafe(18)
        account = active_account(user) or {}
        page = sso_settings.settings_page(
            username=user, is_admin=bool(self._admin_user()), csrf=csrf, csrf_cookie_name=csrf_name,
            message=message, legacy=bool(account.get("legacy")),
            sync=self._password_sync_note(account, password_changed=password_changed), error=status >= 400,
        )
        self._send_html(page, csrf=csrf, nonce=nonce, csrf_cookie_name=csrf_name, status=status)

    def _password_sync_note(self, account: dict, *, password_changed: bool) -> str:
        """For the owner: is the spare copy of the password file equal to the live one."""
        if not account.get("legacy"):
            return ""
        try:
            with open(HTPASSWD, encoding="utf-8") as handle:
                live = handle.read()
            try:
                with open(SYNC_RECEIPT, encoding="utf-8") as handle:
                    receipt = handle.read()
            except OSError:
                receipt = ""
            age = max(0, int(time.time() - os.stat(HTPASSWD).st_mtime))
        except OSError:
            return sso_settings.sync_note("", "", sso_settings.SYNC_GRACE_SECONDS)
        return sso_settings.sync_note(live, receipt, age, password_changed=password_changed)

    def _settings_post(self) -> None:
        data = self._form_data()
        user = self.current_user()
        if data is None or not user:
            self._send_json(403, {"error": "request rejected"})
            return
        if data.get("action", [""])[0] == "password":
            self._change_own_password(user, data)
            return
        self._settings_page("Неизвестная операция.", status=400)

    def _change_own_password(self, user: str, data) -> None:
        old, new = data.get("old_password", [""])[0], data.get("new_password", [""])[0]
        problem = sso_settings.validate_password_change(old, new, data.get("new_password_confirm", [""])[0])
        if problem:
            self._settings_page(problem, status=400)
            return
        wait = LOGIN_ATTEMPTS.begin(self._visitor(), user)
        if wait:
            self._settings_page("Слишком много попыток. Повторите через %d мин." % max(1, wait // 60), status=429)
            return
        account = active_account(user)
        if not account or not verify_password(user, old):
            self._settings_page("Текущий пароль неверен.", status=400)
            return
        LOGIN_ATTEMPTS.succeed(self._visitor(), user)
        if movable_keys_moved(passkeys_module(), user) is False:
            # a key still bound to the old password would be stranded: change nothing instead
            self._settings_page(
                "Не удалось проверить ключи входа. Ничего не изменено. Попробуйте ещё раз.",
                status=503,
            )
            return
        if account["legacy"]:
            message, status = self._change_legacy_password(user, new)
        else:
            try:
                access_control.change_managed_password(ACCESS_DB, user, new)
            except Exception:
                print("[auth] own password change failed for %s" % user, flush=True)
                message, status = "Не удалось сохранить пароль. Ничего не изменено.", 400
            else:
                message, status = "Пароль изменён. Ключи входа продолжают работать.", 200
        if status == 200:
            print("[auth] password changed in the web for %s" % user, flush=True)
        self._settings_page(message, status=status, password_changed=status == 200)

    def _change_legacy_password(self, user: str, new: str) -> tuple[str, int]:
        """The owner's password lives in the mounted password file; server-44 pulls a copy every minute.

        The lock keeps two parallel requests from restoring one's snapshot over the other's write."""
        with HTPASSWD_LOCK:
            try:
                with open(HTPASSWD, "r", encoding="utf-8") as handle:
                    before = handle.read()
                sso_settings.write_in_place(
                    HTPASSWD,
                    sso_settings.htpasswd_with_new_password(before, user, sso_settings.apr1_hash(new)),
                )
                if not verify_password(user, new):
                    raise OSError("written password does not verify")
            except Exception:
                try:
                    sso_settings.write_in_place(HTPASSWD, before)
                except Exception:
                    pass
                print("[auth] own password change failed for the legacy account", flush=True)
                return "Не удалось записать пароль. Ничего не изменено.", 400
            return "Пароль изменён. Копия на запасном узле обновится в течение минуты.", 200

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        if path == "/healthz":
            self.send_response(HTTPStatus.OK)
            self._security_headers()
            self.end_headers()
            return
        if path == "/passkeys":
            self._passkeys_page()
            return
        if path == "/settings":
            self._settings_page()
            return
        if path in ("/check", "/auth/check"):
            user = self.current_user()
            status = HTTPStatus.UNAUTHORIZED if not user else HTTPStatus.NO_CONTENT
            site = self.headers.get("X-Forwarded-Host", "").split(",", 1)[0].split(":", 1)[0]
            if user and site:
                try:
                    if not access_control.can_access(ACCESS_DB, user, site):
                        status = HTTPStatus.FORBIDDEN
                except Exception:
                    status = HTTPStatus.SERVICE_UNAVAILABLE
            self.send_response(status)
            self._security_headers()
            if user and status == HTTPStatus.NO_CONTENT:
                self.send_header("X-GPTAdmin-User", user)
            self.end_headers()
            return
        if path == "/admin":
            self._admin_page()
            return
        if path == "/invite":
            self._invite_page()
            return
        if path in ("/logout", "/auth/logout"):
            self.send_response(HTTPStatus.FOUND)
            self.send_header(
                "Set-Cookie",
                f"{COOKIE_NAME}=; Domain={COOKIE_DOMAIN}; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax",
            )
            self.send_header(
                "Location", safe_rd(query.get("rd", ["https://auth.bezrabotnyi.com/login"])[0])
            )
            self.end_headers()
            return
        if path in ("/", "/login", "/auth/login"):
            redirect = safe_rd(requested_address(parsed.query))
            self._login_page(redirect, query.get("err", [""])[0])
            return
        self.send_response(HTTPStatus.NOT_FOUND)
        self.end_headers()

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/service-grants/verify", "/service-grants/issue", "/service-grants/revoke", "/service-grants/rotate-audit", "/service-grants/reconcile", "/service-grants/activate"):
            action = parsed.path.rsplit("/", 1)[-1]
            if action == "verify" and self.client_address[0] not in SERVICE_GRANT_TRUSTED_PEERS:
                self._send_json(403, {"error": "untrusted verifier"})
                return
            data = self._read_json()
            if data is None or parsed.query:
                self._send_json(400, {"error": "invalid request"})
                return
            auth = self.headers.get_all("Authorization", [])
            if action == "verify":
                if self.headers.get("Cookie") or len(auth) > 1:
                    self._send_json(400, {"error": "ambiguous authorization"})
                    return
                if len(auth) != 1 or not auth[0].startswith("Bearer ") or not auth[0][7:]:
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if set(data) != {"audience", "method", "path"}:
                    self._send_json(400, {"error": "invalid request"})
                    return
                request = {"action": action, "token": auth[0][7:], **data}
            else:
                actor = self._admin_user()
                if auth or not SERVICE_GRANT_OWNER or actor != SERVICE_GRANT_OWNER:
                    self._send_json(403, {"error": "forbidden"})
                    return
                if not self._require_passkey_write():
                    return
                expected = {"subject", "approve", "operation_id"} if action == "issue" else ({"approve"} if action == "rotate-audit" else ({"operation_id", "approve"} if action in ("reconcile", "activate") else {"grant_id", "approve"}))
                if action == "activate": expected = expected | {"receipt", "vault_name"}
                valid_keys = set(data) == expected
                if not valid_keys or data.get("approve") is not True:
                    self._send_json(400, {"error": "explicit approval required"})
                    return
                request = {"action": action, "actor": actor, **{k: v for k, v in data.items() if k != "approve"}}
            if not SERVICE_GRANT_SLOTS.acquire(blocking=False):
                self._send_json(503, {"error": "service grants busy"})
                return
            try:
                try:
                    result = subprocess.run([SERVICE_GRANT_CORE], input=json.dumps(request), text=True,
                                            capture_output=True, timeout=5, check=True)
                    reply = json.loads(result.stdout)
                    status = reply.pop("status")
                    if status not in (200, 201, 400, 401, 403, 404, 409, 503):
                        raise ValueError("invalid grant status")
                except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                    self._send_json(503, {"error": "service grants unavailable"})
                    return
            finally:
                SERVICE_GRANT_SLOTS.release()
            self._send_json(status, reply)
            return
        if parsed.path == "/settings":
            self._settings_post()
            return
        if parsed.path == "/admin":
            data = self._form_data()
            admin = self._admin_user()
            if data is None or not admin:
                self._send_json(403, {"error": "request rejected"})
                return
            action = data.get("action", [""])[0]
            if action == "create":
                username = data.get("username", [""])[0]
                display_name = data.get("display_name", [""])[0]
                sites = data.get("sites", [])
                try:
                    token, _ = access_control.create_invite(ACCESS_DB, username, display_name, sites)
                    self._admin_page(
                        "Пользователь добавлен. Скопируйте ссылку и передайте её пользователю.",
                        invite_link(token),
                    )
                except ValueError:
                    self._admin_page("Проверьте логин и список сайтов.", status=400)
                except Exception:
                    self._admin_page("Не удалось создать пользователя. Проверьте, не занят ли логин.", status=400)
                return
            if action == "reset":
                try:
                    token, _ = access_control.issue_reset_invite(ACCESS_DB, data.get("username", [""])[0])
                except ValueError:
                    self._admin_page("Ссылку можно выдать только обычной учётной записи.", status=400)
                except Exception:
                    self._admin_page("Не удалось создать ссылку.", status=400)
                else:
                    self._admin_page("Ссылка для нового пароля создана. Передайте её пользователю.", invite_link(token))
                return
            if action == "update":
                username = data.get("username", [""])[0]
                sites = data.get("sites", [])
                state = data.get("status", [""])[0]
                try:
                    saved = access_control.update_user(ACCESS_DB, username, sites, state)
                except Exception:
                    saved = False
                self._admin_page(
                    "Доступ сохранён." if saved else "Не удалось сохранить изменения.",
                    status=200 if saved else 400,
                )
                return
            self._admin_page("Неизвестная операция.", status=400)
            return
        if parsed.path == "/invite":
            if not INVITE_SETUP_ENABLED:
                self._invite_page(status=503)
                return
            data = self._form_data()
            if data is None:
                self._send_json(403, {"error": "request rejected"})
                return
            token = data.get("token", [""])[0]
            password = data.get("password", [""])[0]
            confirmation = data.get("password_confirm", [""])[0]
            if password != confirmation:
                self._invite_page("Пароли не совпадают. Попробуйте ещё раз.", status=400, token=token)
                return
            info = access_control.invite_info(ACCESS_DB, token)
            if info and movable_keys_moved(passkeys_module(), info["username"]) is False:
                # setting this password could strand a key: refuse without consuming the link
                self._invite_page(
                    "Сервис ключей входа недоступен. Ничего не изменено, попробуйте ещё раз.",
                    status=503,
                    token=token,
                )
                return
            try:
                username = access_control.consume_invite(ACCESS_DB, token, password)
            except Exception:
                username = None
            if username:
                self._invite_page(success=True)
            else:
                self._invite_page(
                    "Ссылка недействительна, истекла или уже использована. Попросите новую.",
                    status=410,
                    token=token,
                )
            return
        if parsed.path.startswith("/passkey/"):
            module = passkeys_module()
            if module is None:
                self._send_json(404, {"error": "not found"})
                return
            if not self._require_passkey_write():
                return
            data = self._read_json()
            if data is None:
                self._passkey_failure(400)
                return
            routes = {
                "/passkey/auth/options": self._start_passkey_authentication,
                "/passkey/auth/verify": self._finish_passkey_authentication,
                "/passkey/register/options": self._start_passkey_registration,
                "/passkey/register/verify": self._finish_passkey_registration,
                "/passkey/revoke": self._revoke_passkey,
            }
            handler = routes.get(parsed.path)
            if handler is None:
                self._send_json(404, {"error": "not found"})
                return
            try:
                handler(module, data)
            except Exception:
                print("[auth] passkey request rejected", flush=True)
                self._passkey_failure()
            return
        if parsed.path not in ("/login", "/auth/login"):
            self.send_response(HTTPStatus.NOT_FOUND)
            self.end_headers()
            return
        if self.headers.get("Origin", "") != "https://auth.bezrabotnyi.com":
            self._send_json(403, {"error": "request rejected"})
            return
        cookies = parse_cookie(self.headers.get("Cookie", ""))
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/x-www-form-urlencoded":
            self._send_json(403, {"error": "request rejected"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            length = 0
        if length < 1 or length > MAX_JSON_BODY:
            self._send_json(400, {"error": "request rejected"})
            return
        data = urllib.parse.parse_qs(self.rfile.read(length).decode(errors="replace"))
        csrf_cookie_name = data.get("csrf_cookie_name", [CSRF_COOKIE])[0]
        csrf_cookie = (
            cookies.get(csrf_cookie_name, "")
            if valid_csrf_cookie_name(csrf_cookie_name)
            else ""
        )
        csrf_form = data.get("csrf", [""])[0]
        if not csrf_cookie or not hmac.compare_digest(csrf_cookie, csrf_form):
            self._send_json(403, {"error": "request rejected"})
            return
        ajax_login = self.headers.get("X-SSS-Login", "") == "1"
        username = data.get("username", [""])[0].strip()
        password = data.get("password", [""])[0]
        redirect = safe_rd(data.get("rd", [DEFAULT_REDIRECT])[0])
        wait = LOGIN_ATTEMPTS.begin(self._visitor(), username)
        if wait:
            if ajax_login:
                self._send_login_pause(wait)
                return
            print("[auth] password attempts paused for %s" % self._visitor(), flush=True)
            self.send_response(HTTPStatus.FOUND)
            self.send_header(
                "Location", "/login?err=wait&rd=" + urllib.parse.quote(redirect, safe="")
            )
            self.end_headers()
            return
        verified_username = authenticate_password(username, password)
        if verified_username:
            LOGIN_ATTEMPTS.succeed(self._visitor(), verified_username)
            session_cookie = (
                f"{COOKIE_NAME}={make_token(verified_username)}; Domain={COOKIE_DOMAIN}; "
                f"Path=/; Max-Age={SESSION_TTL}; Secure; HttpOnly; SameSite=Lax"
            )
            if ajax_login:
                self._send_json(
                    200,
                    {"ok": True, "redirect": redirect},
                    headers=(("Set-Cookie", session_cookie),),
                )
                return
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Set-Cookie", session_cookie)
            self.send_header("Location", redirect)
        else:
            if ajax_login:
                self._send_json(401, {"ok": False})
                return
            self.send_response(HTTPStatus.FOUND)
            self.send_header(
                "Location", "/login?err=1&rd=" + urllib.parse.quote(redirect, safe="")
            )
        self.end_headers()


if __name__ == "__main__":
    users = read_users()
    access_control.initialize(ACCESS_DB, read_site_catalog(), users)
    moved = rebind_passkeys(users)
    if moved:
        print("[auth] passkey rebind: %d key(s) now belong to the account, not the password" % moved, flush=True)
    http.server.ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()

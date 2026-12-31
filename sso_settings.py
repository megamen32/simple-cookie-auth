"""Signed-in settings for the shared sign-in: one menu, own password, plain key refusals.

Decisions and HTML live here; cookie_auth.py keeps the HTTP and database effects.
"""

from __future__ import annotations

import datetime
import hashlib
import html
import os
import subprocess

from sso_ui import frame, menu_html, notice

MIN_PASSWORD = 12
MAX_PASSWORD = 1024
# The spare node pulls the password file every minute; longer than this means it failed.
SYNC_GRACE_SECONDS = 240
# The owner's wall clock: the pod itself runs in UTC, and Moscow has no summer time.
OWNER_CLOCK = datetime.timezone(datetime.timedelta(hours=3))

REFUSALS = {
    "unknown": "Этот ключ не зарегистрирован на сервере. Войдите паролем и добавьте ключ заново.",
    "stale": "Этот ключ относится к прежней учётной записи или старому паролю. "
             "Войдите паролем и добавьте ключ заново.",
    "disabled": "Учётная запись отключена. Вход по ключу недоступен.",
    "unavailable": "Не удалось проверить ключ. Попробуйте ещё раз или войдите паролем.",
    "handle": "Ключ не принадлежит этой учётной записи.",
    "signature": "Не удалось подтвердить ключ. Попробуйте ещё раз или войдите паролем.",
}
# The device is told to forget only a key that can never sign in again.
FORGET = frozenset({"unknown", "stale"})
REFUSAL_STATUS = {"unavailable": 503}


def refusal_body(reason: str, credential_id: str = "") -> dict[str, str]:
    """Answer a refused key with a plain reason; the id is sent only for a dead key."""
    body = {
        "error": "passkey operation failed",
        "reason": reason,
        "message": REFUSALS.get(reason, "Не удалось войти по ключу."),
    }
    if reason in FORGET and credential_id:
        body["credential_id"] = credential_id
    return body


def validate_password_change(old: str, new: str, confirm: str) -> str | None:
    """Plain reason to refuse the form, None when the change may be applied."""
    if not old:
        return "Введите текущий пароль."
    if new != confirm:
        return "Новые пароли не совпадают."
    if not MIN_PASSWORD <= len(new) <= MAX_PASSWORD:
        return f"Новый пароль должен быть от {MIN_PASSWORD} до {MAX_PASSWORD} символов."
    if len(new.encode()) > 256:
        # openssl reads one line of at most 256 bytes for APR1: a longer password silently loses its tail
        return "Новый пароль длиннее 256 байт — такой пароль не поддерживается."
    if "\n" in new or "\r" in new:
        return "Новый пароль не должен содержать перевод строки."
    if new == old:
        return "Новый пароль должен отличаться от текущего."
    return None


def htpasswd_with_new_password(content: str, username: str, apr1_hash: str) -> str:
    """The password file with the user's own line replaced where it stands; other lines stay."""
    prefix = username + ":"
    lines = [f"{prefix}{apr1_hash}" if line.startswith(prefix) else line for line in content.splitlines()]
    present = any(line.startswith(prefix) for line in content.splitlines())
    return "\n".join(lines + ([] if present else [f"{prefix}{apr1_hash}"])) + "\n"


def apr1_hash(password: str) -> str:
    """Apache MD5 hash of the password, the format sso-passwd writes; spaces are kept."""
    result = subprocess.run(
        ["openssl", "passwd", "-apr1", "-stdin"],
        input=(password + "\n").encode(),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=3,
        check=False,
    )
    value = result.stdout.decode().strip()
    if not value.startswith("$apr1$"):
        raise RuntimeError("password hash failed")
    return value


def write_in_place(path: str, content: str) -> None:
    """Rewrite the mounted password file itself: the pod mounts this very file."""
    with open(path, "r+", encoding="utf-8") as handle:
        handle.seek(0)
        handle.write(content)
        handle.truncate()
        handle.flush()
        os.fsync(handle.fileno())


def sync_note(live_text: str, receipt_text: str, live_age: int) -> str:
    """What the owner reads about the spare copy of the password file.

    server-44 writes the receipt back after it made its copy equal: the digest of the
    file it copied and the time. `live_age` is how many seconds ago the live file changed.
    No receipt ever written means this installation has no spare copy: nothing to say.
    """
    lines = receipt_text.split()
    if lines[:1] and lines[0] == hashlib.sha256(live_text.encode()).hexdigest():
        try:
            when = " в " + datetime.datetime.fromtimestamp(int(lines[1]), OWNER_CLOCK).strftime("%H:%M")
        except (ValueError, IndexError, OverflowError):
            when = ""
        return "Копия пароля на запасном узле (server-44 и Home Assistant) синхронизирована" + when + "."
    if live_age < SYNC_GRACE_SECONDS:
        return "Копия пароля на запасном узле обновляется (около минуты)."
    if not lines:
        return ""
    return ("Копия пароля на запасном узле НЕ обновлена дольше четырёх минут. "
            "Синхронизация на server-44 остановилась: проверьте её таймер.")


def settings_page(
    *, username: str, is_admin: bool, csrf: str, csrf_cookie_name: str,
    message: str = "", legacy: bool = False, sync: str = "", error: bool = False,
) -> str:
    """The signed-in settings page: own password, where keys are added, the sync state."""
    hidden = (
        f'<input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}">'
        f'<input type="hidden" name="csrf_cookie_name" value="{html.escape(csrf_cookie_name, quote=True)}">'
    )
    message_html = notice(message, error=error)
    sync_html = f'<div class="feedback"><p class="sync">{html.escape(sync)}</p></div>' if legacy and sync else ""
    content = f'''{message_html}
<section class="panel">
  <div class="panel-heading"><h2>Сменить пароль</h2><p>Ключи входа продолжат работать.</p></div>
  <div class="panel-body">
    <form method="post" action="/settings">{hidden}<input type="hidden" name="action" value="password">
      <div class="form-fields">
        <label class="text-field"><span>Текущий пароль</span><input name="old_password" type="password" autocomplete="current-password" required></label>
        <label class="text-field"><span>Новый пароль (не менее {MIN_PASSWORD} символов)</span><input name="new_password" type="password" autocomplete="new-password" minlength="{MIN_PASSWORD}" maxlength="{MAX_PASSWORD}" required></label>
        <label class="text-field"><span>Повторите новый пароль</span><input name="new_password_confirm" type="password" autocomplete="new-password" required></label>
      </div>
      <div class="action-row"><button type="submit" class="primary-button">Сменить пароль</button></div>
    </form>
    {sync_html}
  </div>
</section>
<section class="panel">
  <div class="panel-heading"><h2>Ключи входа</h2><p>Чтобы добавить ключ этого устройства, введите пароль на странице входа.</p></div>
  <div class="panel-body"><div class="action-row">
    <a class="secondary-button" href="/login">Добавить ключ</a>
    <a class="link" href="/passkeys">Мои ключи</a>
  </div></div>
</section>'''
    return frame("/settings", "Свой пароль", content, username=username, is_admin=is_admin,
                 eyebrow="Настройки входа", intro=f"Вы меняете пароль для {username}.", compact=True)

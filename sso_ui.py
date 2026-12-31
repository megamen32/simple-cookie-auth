'''Presentation shared by Access Console pages. No auth decisions live here.'''

import base64
import datetime
import html
import re
from pathlib import Path

STYLESHEET = Path(__file__).with_name("sso.css").read_text(encoding="utf-8")
LOCK_ICON = ('<svg aria-hidden="true" viewBox="0 0 24 24"><rect x="4" y="10" width="16" height="11" rx="2"/>'
             '<path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>')
ACCOUNT_LINKS = (
    ("/admin", "♙", "Пользователи"),
    ("/passkeys", LOCK_ICON, "Ключи входа"),
    ("/settings", "⚙", "Свой пароль"),
)
PUBLIC_LINKS = (("/login", "↪", "Вход"),)
LOGOUT = "/logout?rd=https%3A%2F%2Fauth.bezrabotnyi.com%2Flogin"


def menu_html(active: str, is_admin: bool, *, signed_in: bool = True) -> str:
    links = []
    for href, icon, title in ACCOUNT_LINKS if signed_in else PUBLIC_LINKS:
        if href == "/admin" and not is_admin:
            continue
        current = ' aria-current="page"' if href == active else ""
        links.append(f'<a href="{href}"{current}><span class="nav-icon" aria-hidden="true">'
                     f'{icon}</span>{title}</a>')
    return '<nav class="sso-menu" aria-label="Разделы SSO">' + "".join(links) + "</nav>"


def frame(
    active: str, title: str, content: str, *, username: str = "", is_admin: bool = False,
    eyebrow: str = "", intro: str = "", hero_extra: str = "", script: str = "",
    compact: bool = False, no_referrer: bool = False,
) -> str:
    '''Render the shared frame. Content, hero_extra and script are template HTML.'''
    user = html.escape(username)
    signed_in = bool(username)
    menu = menu_html(active, is_admin, signed_in=signed_in)
    role = "Суперадминистратор" if is_admin else "Учётная запись SSO"
    identity = (
        '<div class="sidebar-bottom"><div class="admin-mini">'
        f'<span class="avatar" aria-hidden="true">{html.escape(username[:1].upper())}</span>'
        f'<span><strong>{user}</strong><small>{role}</small></span></div>'
        f'<a class="logout" href="{LOGOUT}">Выйти из панели</a></div>'
        if signed_in else ""
    )
    actions = (
        '<div class="top-actions"><span class="secure-pill"><span class="secure-dot" aria-hidden="true"></span>'
        f'Защищённая сессия</span><a class="top-logout" href="{LOGOUT}">Выйти</a></div>'
        if signed_in else ""
    )
    breadcrumb = "Управление" if signed_in else "Учётная запись"
    tab = {href: label for href, _, label in (*ACCOUNT_LINKS, *PUBLIC_LINKS)}.get(active, "Установка пароля")
    kicker = f'<p class="eyebrow">{html.escape(eyebrow)}</p>' if eyebrow else ""
    description = f'<p class="hero-copy">{html.escape(intro)}</p>' if intro else ""
    referrer = '<meta name="referrer" content="no-referrer">' if no_referrer else ""
    width = " content-narrow" if compact else ""
    return f'''<!doctype html>
<html lang="ru"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light">{referrer}
<title>{html.escape(title)} · SSO</title>
<style>{STYLESHEET}</style>
</head><body><div class="layout">
<aside class="sidebar">
  <div class="brand"><span class="brand-mark" aria-hidden="true">A</span><span><span class="brand-name">Access Console</span><span class="brand-caption">единая точка управления</span></span></div>
  <p class="nav-label">Рабочая область</p>
  {menu}
  {identity}
</aside>
<main class="main">
  <div class="topline"><div class="breadcrumb"><span>{breadcrumb}</span><span aria-hidden="true">/</span><strong>{tab}</strong></div>{actions}</div>
  <section class="hero"><div>{kicker}<h1>{html.escape(title)}</h1>{description}</div>{hero_extra}</section>
  <div class="page-content{width}">{content}</div>
</main></div>
{script}
</body></html>'''


def notice(message: str, *, error: bool = False) -> str:
    if not message:
        return ""
    variant, icon = ("error-notice", "!") if error else ("success-notice", "✓")
    return (f'<div class="notice {variant}" role="status"><span class="notice-icon" aria-hidden="true">'
            f'{icon}</span><p>{html.escape(message)}</p></div>')


def key_row(key: dict) -> str:
    '''Keep the device name, moving the old generated core suffix into details.'''
    label = re.sub(r"\s*·\s*\d+\s+(?:ядро|ядра|ядер)\s*$", "", key["label"]).strip()
    name = html.escape(label or "Устройство")
    key_id = base64.urlsafe_b64encode(key["credential_id"]).decode().rstrip("=")
    created = datetime.datetime.fromtimestamp(key["created_at"], datetime.timezone.utc).strftime("%d.%m.%Y")
    last_used = key["last_used_at"]
    used = (datetime.datetime.fromtimestamp(last_used, datetime.timezone.utc).strftime("%d.%m.%Y")
            if last_used else "ещё не использован")
    cores = html.escape(str(key["logical_cores"])) if key["logical_cores"] is not None else "не сообщено"
    agent = html.escape(key["user_agent"] or "User-Agent не сохранён для этого ключа")
    return f'''<li class="account-card key-card">
<div class="key-row"><span class="avatar" aria-hidden="true">{LOCK_ICON}</span>
<div class="key-identity"><h3>{name}</h3>
<p>Добавлен: {created}<br>Последний вход: {used}</p></div>
<button type="button" class="secondary-button revoke" data-id="{key_id}" aria-label="Удалить ключ: {name}">Удалить</button></div>
<details class="access-details key-details"><summary>Сведения об устройстве</summary>
<p>Логических ядер по данным браузера: {cores}</p><p><code>{agent}</code></p></details>
</li>'''

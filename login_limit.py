"""Password attempt limit per visitor address: pure decisions plus one small store."""

import ipaddress
import threading
import time

MAX_FAILURES = 3
WINDOW_SECONDS = 15 * 60
MAX_ADDRESSES = 20000


def parse_address(value):
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    return getattr(address, "ipv4_mapped", None) or address


def visitor_address(peer, forwarded_for, proxies):
    """Rightmost address not added by our own proxies; the header counts only from them."""
    if peer not in proxies:
        return peer
    for part in reversed(forwarded_for.split(",")):
        address = parse_address(part)
        if address is None:
            return peer
        if str(address) not in proxies:
            return str(address)
        peer = str(address)
    return peer


def bucket(address):
    """One IPv6 subscriber owns a whole /64, so count it as one visitor."""
    parsed = parse_address(address)
    if parsed is None:
        return address
    if parsed.version == 6:
        return str(ipaddress.ip_network((parsed, 64), strict=False))
    # The same IPv4 visitor written as ::ffff:a.b.c.d shares the bucket.
    return str(parsed)


def recent(attempts, now):
    return tuple(t for t in attempts if now - t < WINDOW_SECONDS)


def retry_after(attempts, now):
    """Seconds until a new attempt is allowed, 0 when it is allowed now."""
    live = recent(attempts, now)
    if len(live) < MAX_FAILURES:
        return 0
    return max(1, int(live[0] + WINDOW_SECONDS - now + 0.999))


class AttemptStore:
    """Attempts are booked before the slow password check, so parallel guesses count too.

    Attempts are kept per account, so one account's success frees only its own failures:
    a success must never clear another account's path to the pause.
    """

    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._lock = threading.Lock()
        self._attempts = {}

    def begin(self, address, account=""):
        key, now = bucket(address), self._clock()
        with self._lock:
            per_account = {name: recent(times, now) for name, times in self._attempts.get(key, {}).items()}
            attempts = tuple(t for times in per_account.values() for t in times)
            wait = retry_after(attempts, now)
            if wait:
                return wait
            if len(self._attempts) >= MAX_ADDRESSES:
                self._attempts = {
                    key: {name: times for name, times in per.items() if times}
                    for key, per in self._attempts.items()
                }
                self._attempts = {key: per for key, per in self._attempts.items() if per}
            per_account[account] = per_account.get(account, ()) + (now,)
            self._attempts[key] = per_account
            return 0

    def succeed(self, address, account=""):
        with self._lock:
            key = bucket(address)
            per_account = self._attempts.get(key)
            if per_account is not None:
                per_account.pop(account, None)
                if not per_account:
                    self._attempts.pop(key, None)

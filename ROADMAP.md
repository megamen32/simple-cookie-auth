# Roadmap

Open items, newest last. Anything here is real work somebody should pick; it did not fit the change that named it.

- `cookie_auth.py` is ~1970 lines, over the 800-line limit: split it (HTTP handlers vs. the password/passkey effects) without changing behavior. Found in the review round of PR #4 (31.12.2026).
- The login limiter is per-process and per-address: a restart clears it and a shared NAT address pools strangers together. A shared store or per-account windows would close it (CWE-307 follow-up beyond the per-account `succeed` fix already shipped in PR #4).

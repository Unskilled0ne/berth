> **Moved.** This guard is now `berth` in [appsec-gates](https://github.com/Unskilled0ne/appsec-gates), alongside the other application-security guards and an AST scanner. This repository is archived.

# berth

**OAuth `redirect_uri` validated by exact match — authorization-code hijack proven blocked both ways in CI.**

In an OAuth / OpenID flow the server sends the authorization code to
`redirect_uri`. Validate that URI with a `startswith` or `contains` check and an
attacker registers a lookalike — `https://app.example.com.evil.com/callback`,
`https://app.example.com/callbackevil`, or the genuine prefix plus an extra
path/query — and the code is delivered to **them**: account takeover. The only
safe rule is an **exact match** against the pre-registered URIs. `berth` shows
the lookalikes passing the naive check, then being rejected by exact matching —
on every push.

```
registered = "https://app.example.com/callback"

is_allowed_unsafe("…/callbackevil")            ─► True  (startswith)   → HIJACK (the risk)
is_allowed_unsafe("…/callback?next=//evil")     ─► True  (startswith)   → HIJACK
is_allowed_safe(  "…/callbackevil")             ─► False (not exact)    → BLOCKED
is_allowed_safe(  "https://app.example.com.evil.com/callback") ─► False → BLOCKED
is_allowed_safe(  "https://app.example.com/callback")          ─► True  → OK
```

## How it works

[`berth.py`](berth.py):

- **`is_allowed_safe(redirect_uri, registered)`** — returns `True` only if the
  URI is byte-for-byte equal to a registered one. No normalization, no prefix, no
  wildcard — the client must send exactly what it registered.
- **`is_allowed_unsafe`** — the `startswith` check, included only to demonstrate
  the takeover in the tests.

## Run it

Requires Docker.

```bash
bash tests/run_redirecturi.sh
```

Expected tail:

```
 berth redirect_uri: 12 passed, 0 failed
```

## Layout

```
berth.py            is_allowed_safe (exact match) + is_allowed_unsafe (the demo)
tests/test_berth.py the two-way proof (lookalikes pass the prefix check, then exact match rejects; genuine accepted)
tests/run_redirecturi.sh runs it in a pinned Python image
.github/workflows/  CI: the redirect_uri proof + shellcheck
```

## Limits (what this does and does not prove)

- **Exact match is the rule the OAuth spec intends.** RFC 6749 §3.1.2 and the
  Security BCP require simple string comparison against registered URIs (the one
  narrow exception is `localhost` ports for native apps). Don't "improve" it with
  prefix or wildcard matching.
- **Register full, absolute URIs.** Store the complete `scheme://host/path`
  (including the path), register every legitimate callback explicitly, and avoid
  open query parameters on the callback that could be abused downstream.
- **This is one control in the flow.** Also bind the authorization request to a
  `state` value and use PKCE so a delivered code can't be replayed, and keep the
  client secret confidential — exact `redirect_uri` matching closes the delivery
  hole, not the whole flow.
- **`is_allowed_unsafe` is a teaching device** that must never ship.

## License

MIT — see [LICENSE](LICENSE).

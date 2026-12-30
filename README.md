# CipherAudit

Edge TLS & OpenSSL cipher suite auditor running on Cloudflare Workers with zero external dependencies.

## Features
- Parses OpenSSL cipher strings and IANA TLS 1.2 / TLS 1.3 cipher suite lists.
- Evaluates key exchange (ECDHE, DHE, static RSA, anonymous), authentication, encryption mode (AEAD vs CBC), MAC, Perfect Forward Secrecy (PFS), and FIPS 140-3 readiness.
- Flags known vulnerabilities including RC4, 3DES (SWEET32), CBC (Lucky13), static RSA, SHA-1/MD5 MACs, and NULL/anonymous suites.
- Generates hardened Nginx TLS configuration snippets tailored to Modern, Intermediate, or FIPS 140-3 profiles.

## Endpoints
- `GET /` — Interactive dark/light web UI.
- `GET /health` — Health check returning `{"ok":true}`.
- `POST /api/audit` — Accepts `{"ciphers":"...","profile":"modern-tls13|intermediate|fips-140-3"}` and returns structured audit results.
# CIPHER-FORGE

**Browser-Native WebCrypto AES-256-GCM (PBKDF2-SHA256 250k Rounds), Live SHA-256/384/512 & HMAC Signer, and CSPRNG Key Entropy Workbench.**

> **Live Demo:** https://harmfuldz-netizen.github.io/cipher-forge/

CIPHER-FORGE runs entirely inside your browser using the W3C **Web Cryptography API (`window.crypto.subtle`)** and hardware-backed `crypto.getRandomValues()`. Zero external crypto libraries, zero network calls, zero build tooling.

## Features

- **AES-256-GCM Authenticated Encryption:**
  - Key derivation via `PBKDF2-HMAC-SHA256` at **250,000 iterations** with a fresh random `16-byte` salt per message.
  - Fresh `12-byte` (96-bit) random GCM nonce/IV and built-in `128-bit` authentication tag to detect tampering or wrong passphrases.
  - Armored `PX1:<Base64(Salt || IV || Ciphertext || Tag)>` transport format with chunked Base64 encoding for large payloads, passphrase entropy indicator, and one-click CSPRNG passphrase generation.
- **Live SHA-256 / SHA-384 / SHA-512 & HMAC-SHA256 Signer:**
  - Real-time UTF-8 byte counter and simultaneous `SHA-256`, `SHA-384`, `SHA-512`, and keyed `HMAC-SHA256` computation on every keystroke.
  - Dedicated one-click copy buttons for every digest.
- **CSPRNG Key Entropy Lab:**
  - Rejection-sampled unbiased random password generator (12–64 chars, configurable character classes).
  - One-click `256-bit` raw Hex keys, `256-bit` Base64URL API/JWT secrets, and RFC 4122 `UUID v4` identifiers with real-time entropy meter.
- **Interactive Toast Notifications:** Clean non-blocking feedback on copy, encrypt, decrypt, key generation, and error states.

## Architecture

```text
cipher-forge/
├── index.html   # Tabbed 3-pane workbench layout with accessible controls
├── styles.css   # Nocturne dark palette, responsive layout & toast animations
├── app.js       # SubtleCrypto AES-GCM/PBKDF2, SHA-256/384/512/HMAC & unbiased CSPRNG
├── README.md    # Documentation & local server guide
└── LICENSE      # MIT License
```

## Run Locally

WebCrypto `crypto.subtle` requires a secure context (`https://` or `http://localhost`):

```bash
git clone https://github.com/harmfuldz-netizen/cipher-forge.git
cd cipher-forge

python -m http.server 8080
# or: npx serve .
```

Visit `http://localhost:8080` in your browser.

## License

MIT © 2026 POSTYZX (`harmfuldz-netizen`) — see [LICENSE](./LICENSE).

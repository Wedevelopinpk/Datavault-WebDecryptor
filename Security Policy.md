# Security Policy

## Scope

This repository contains **only** the client-side, decrypt-only **DataVault Web Decryptor** static web application. It contains no encryption, vault-creation, backend, or cloud-sync code.

## Security Guarantees

* **Zero Network Calls:** Enforced by `Content-Security-Policy: connect-src 'none'` and checked during CI builds.
* **Native WebCrypto:** All decryption executes in a browser Web Worker using `crypto.subtle`.
* **Volatile RAM:** Passphrases, keys, and decrypted outputs are never persisted to disk, `localStorage`, or cookies by the application.

## Reporting a Vulnerability

If you discover a security vulnerability in DataVault Web Decryptor, please **do not** open a public issue. Instead, report it privately via:

* **Email:** `wedevelopinpk@gmail.com`
* **Subject:** `[Security] DataVault Web Decryptor`

Please include a clear description of the issue, steps to reproduce, and any relevant proof of concept.
<div align="center">

# DataVault Web Decryptor

**Open-source, decrypt-only, 100% client-side recovery tool for DataVault `.vlt` containers and V5/V6/V3 `.dat` files.**

[![Zero Network](https://img.shields.io/badge/Network-Zero%20Requests-0F766E?style=for-the-badge)](https://wedevelopinpk.github.io/Datavault-WebDecryptor/)
[![WebCrypto](https://img.shields.io/badge/Crypto-WebCrypto%20Native-EAB949?style=for-the-badge)](#security--architecture)
[![Mode](https://img.shields.io/badge/Mode-Decrypt--Only-1E293B?style=for-the-badge)](#scope--transparency)
[![Release](https://img.shields.io/badge/Release-v1.0.0-2563EB?style=for-the-badge)](https://github.com/Wedevelopinpk/Datavault-WebDecryptor/releases/latest)

[Live Web App](https://wedevelopinpk.github.io/Datavault-WebDecryptor/) · [Download Offline `.zip`](https://github.com/Wedevelopinpk/Datavault-WebDecryptor/releases/latest) · [Security Policy](./SECURITY.md) · [Offline Guide](./HOW-TO-USE.txt)

</div>

---

## Overview

All cryptographic operations run natively inside a browser **Web Worker** using **WebCrypto (`crypto.subtle`)** in volatile RAM—with **zero backend servers, zero WebAssembly, zero trackers, and zero network calls** (`Content-Security-Policy: connect-src 'none'`).

> **Scope & Transparency Note:** This repository open-sources the client-side decryption and recovery path so anyone can verify how DataVault containers are decoded and run disaster recovery offline. It contains **no encryption, vault-creation, or cloud-sync code**.

---

## Key Guarantees

| Guarantee | Details |
| :--- | :--- |
| **100% Client-Side** | Runs strictly inside your browser's Web Worker in volatile RAM. |
| **Zero Network Activity** | Enforced via `Content-Security-Policy: connect-src 'none'` and verified in CI (`dist/` contains zero `http://` or `https://` runtime URLs). |
| **Native WebCrypto Only** | Uses standard `crypto.subtle` APIs—no WebAssembly blobs, no opaque binaries, no third-party crypto bundles. |
| **Decrypt-Only** | Designed solely for recovery and verification of `.vlt` containers and V5/V6/V3 `.dat` files. |
| **Supported Keys** | 24-word BIP-39 Recovery Phrase, `DVK1-...` Share Key, or 64-character Hex Key. |

---

## How to Use

Choose either **Online Mode** (instant webpage) or **Offline Mode** (downloadable `.zip` bundle for air-gapped recovery). Full step-by-step instructions are also bundled inside every release in [`HOW-TO-USE.txt`](./HOW-TO-USE.txt).

### Option 1: Online Mode (Live Webpage)

Open the live static webpage directly in your browser:

* **Web App:** `https://wedevelopinpk.github.io/Datavault-WebDecryptor/`

1. Open the link above in Chrome, Edge, Firefox, or Safari.
2. *(Optional)* Disconnect from the internet once the page finishes loading—decryption runs 100% locally in RAM with zero network requests.
3. Drop or select your `.vlt` or `.dat` file, enter your **24-word BIP-39 Recovery Phrase**, **`DVK1-...` Share Key**, or **64-char Hex Key**, and click **Decrypt File in RAM**.
4. Click **Download Decrypted File**, then click **Wipe Memory & Reset** and close the tab.

---

### Option 2: Offline Mode (Download `.zip` Release — Recommended for Recovery Phrases)

1. Go to [**Releases**](https://github.com/Wedevelopinpk/Datavault-WebDecryptor/releases/latest) and download both:
   * `datavault-web-decryptor-v1.0.0-offline.zip`
   * `SHA256SUMS.txt`
2. Follow the instructions for your operating system below (also included inside the `.zip` as `HOW-TO-USE.txt`):

#### Windows (10 / 11)
1. **Verify checksum** in PowerShell inside your Downloads folder:
   ```powershell
   Get-FileHash .\datavault-web-decryptor-v1.0.0-offline.zip -Algorithm SHA256
   Get-Content .\SHA256SUMS.txt
   ```
   Confirm the two SHA-256 hashes match exactly (case-insensitive).
2. Extract `datavault-web-decryptor-v1.0.0-offline.zip`.
3. Disconnect from Wi-Fi / Ethernet (recommended when entering a 24-word recovery phrase).
4. Open `index.html` inside the extracted folder in Chrome, Edge, or Firefox.
5. Decrypt your file, download the result, click **Wipe Memory & Reset**, and close the tab.

#### Linux / macOS
1. **Verify checksum** in Terminal inside your Downloads folder:
   ```bash
   sha256sum -c SHA256SUMS.txt
   ```
   *(On macOS, you can also use `shasum -a 256 -c SHA256SUMS.txt`.)*
2. Extract the archive:
   ```bash
   unzip datavault-web-decryptor-v1.0.0-offline.zip
   ```
3. Disconnect from the network (recommended), open `datavault-web-decryptor/index.html` in your browser, decrypt your file, click **Wipe Memory & Reset**, and close the tab.

---

## Security & Architecture

* **Strict Content Security Policy:** Runtime network egress is disabled with `connect-src 'none'`.
* **Volatile Memory Only:** Keys and decrypted payloads live only in RAM during the active session and are discarded when you click **Wipe Memory & Reset** or close the tab.
* **Reproducible Verification:** Every release publishes `SHA256SUMS.txt` so you can verify archive integrity before opening it offline.

For vulnerability reporting and threat-model details, see [`SECURITY.md`](./SECURITY.md).

---

## Support & Contact

* **Repository:** `https://github.com/Wedevelopinpk/Datavault-WebDecryptor`
* **Live App:** `https://wedevelopinpk.github.io/Datavault-WebDecryptor/`
* **Releases:** `https://github.com/Wedevelopinpk/Datavault-WebDecryptor/releases/latest`
* **Contact:** `wedevelopinpk@gmail.com`
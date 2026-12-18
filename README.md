# DataVault Web Decryptor

An open-source, **decrypt-only**, 100% client-side recovery tool for DataVault `.vlt` containers and V5/V6/V3 `.dat` files.

All cryptographic operations run natively inside a browser Web Worker using **WebCrypto (`crypto.subtle`)** in volatile RAM—with **zero backend servers, zero WebAssembly, zero trackers, and zero network calls** (`Content-Security-Policy: connect-src 'none'`).

> **Scope & Transparency Note:** This repository open-sources the client-side decryption and recovery path so anyone can verify how DataVault containers are decoded and run disaster recovery offline. It contains no encryption, vault-creation, or cloud-sync code.

---

## How to Use

Choose either **Online Mode** (instant webpage) or **Offline Mode** (downloadable `.zip` bundle for air-gapped recovery). Full step-by-step instructions are also bundled inside every release in [`HOW-TO-USE.txt`](./HOW-TO-USE.txt).

### Option 1: Online Mode (Live Webpage)

Open the live static webpage directly in your browser:

* **Web App:** `https://YOUR_USERNAME.github.io/YOUR_REPO/`

1. Open the link above in Chrome, Edge, Firefox, or Safari.
2. *(Optional)* Disconnect from the internet once the page finishes loading—decryption runs 100% locally in RAM with zero network requests.
3. Drop or select your `.vlt` or `.dat` file, enter your **24-word BIP-39 Recovery Phrase**, **`DVK1-...` Share Key**, or **64-char Hex Key**, and click **Decrypt File in RAM**.
4. Click **Download Decrypted File**, then click **Wipe Memory & Reset** and close the tab.

---

### Option 2: Offline Mode (Download `.zip` Release — Recommended for Recovery Phrases)

1. Go to [**Releases**](https://github.com/YOUR_USERNAME/YOUR_REPO/releases/latest) and download both:
   * `datavault-web-decryptor-<version>-offline.zip`
   * `SHA256SUMS.txt`
2. Follow the instructions for your operating system below (also included inside the `.zip` as `HOW-TO-USE.txt`):

#### Windows (10 / 11)
1. **Verify checksum** in PowerShell inside your Downloads folder:
   ```powershell
   Get-FileHash .\datavault-web-decryptor-*.zip -Algorithm SHA256
   Get-Content .\SHA256SUMS.txt

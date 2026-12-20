# PHP PDF Digital Signer

A lightweight, zero-dependency, single-file PHP web utility to cryptographically sign and verify PDF documents (`PDF 1.0–1.7`) using PKCS#7 detached signatures (`adbe.pkcs7.detached`) and pure PHP + OpenSSL.

No Composer, no external libraries, and no `qpdf` required.

## Features

- **Single-File Deployment** — Drop `pdf_signer.php` onto any PHP 7.4+ server and open it in a browser.
- **Full PDF 1.0–1.7 Support** — Parses both classic `xref` tables (PDF 1.0–1.4) and modern PDF 1.5+ compressed cross-reference streams (`/Type /XRef`) and object streams (`/Type /ObjStm`), including FlateDecode and PNG Predictor 12 decoding.
- **Incremental PDF Signing** — Preserves original document bytes and prior signatures via valid PDF incremental updates (with automatic `qpdf` normalization only if installed).
- **Auto-Detected Defaults** — Pre-fills Organization Name (server hostname), Signer Name (root domain, handling multi-part TLDs like `.com.bd`), Location (`Dhaka, Bangladesh`), and Contact Info (`info@<domain>`).
- **Built-in Signature & Certificate Verification** — Verify any signed PDF (including third-party providers like Adobe, DocuSign, and Dropbox Sign):
  - Cryptographic PKCS#7 / CAdES digest verification (`openssl cms -verify` & `openssl smime -verify`)
  - Full BER indefinite-length (`30 80 ... 00 00`) support for `ETSI.CAdES.detached` signatures
  - `/ByteRange` full-document coverage check (detects post-signing modifications)
  - Automatic multi-certificate chain leaf extraction (displays the true signer certificate instead of the Root CA)
  - Full metadata decoding (UTF-16BE, hex, and WinAnsi strings regardless of `/ByteRange` ordering)
  - Displays Subject, Issuer, Validity Period, Serial Number, Algorithm, and SHA-256 Fingerprint
- **Unique Serial Tracking (`serial.txt`)** — Generates a unique 8-character uppercase alphanumeric serial (`A-Z`, `0-9`, collision-checked against `serial.txt`) and an 8-hex-character X.509 certificate serial, logging each signed file in `serial.txt` with `Asia/Dhaka (+0600)` timestamps, metadata, certificate SHA-256 fingerprint, and signed PDF MD5 hash.

## Requirements

- **PHP** 7.4 or higher (PHP 8.x recommended)
- **OpenSSL** PHP extension (`openssl`) — required
- **zlib** PHP extension (`zlib`) — required for PDF 1.5+ `FlateDecode` streams
- **OpenSSL CLI** (`openssl` binary) — recommended for full cryptographic verification in the **Verify Certificate** tab
- **Writable directory** — required to append audit entries to `serial.txt`

## Installation & Usage

1. Upload `pdf_signer.php` to your web server directory (e.g., `/var/www/html/sign/pdf_signer.php` or `public_html/pdf_signer.php`).
2. Ensure the directory is writable by the web server user if you want `serial.txt` logging enabled.
3. Open `https://your-domain.com/pdf_signer.php` in your browser.

### Signing a PDF

1. On the **Sign PDF** view, drag and drop (or select) any unencrypted PDF (max 20 MB).
2. Review or edit the auto-filled **Organization Name**, **Signer Name**, **Reason**, **Location**, and **Contact Info**.
3. Click **Sign & Download PDF** to download `signed_<filename>.pdf`.
4. The signing record (with unique `[SL: XXXXXXXX]` code, X.509 serial, SHA-256 fingerprint, and MD5 of the new file) is appended to `serial.txt` in `Asia/Dhaka (+0600)` time.

### Verifying a PDF

1. Switch to **Verify Certificate**.
2. Upload any digitally signed PDF (signed by this tool, DocuSign, Dropbox Sign, Adobe Acrobat, etc.).
3. Click **Verify Digital Certificate** to inspect cryptographic integrity, document coverage, CA vs. self-issued status, and full X.509 certificate details.

## Security Recommendations

- **Protect `serial.txt`** — Block direct web access to the log file if `pdf_signer.php` is hosted in a public web root:

  **Apache (`.htaccess`)**
  ```apache
  <Files "serial.txt">
      Require all denied
  </Files>
  ```

  **Nginx**
  ```nginx
  location = /serial.txt {
      deny all;
      return 403;
  }
  ```

- **Restrict Access** — Add HTTP Basic Auth or place the tool behind authentication if you do not want anonymous visitors signing documents under your domain name.
- **Privacy** — Uploaded PDFs and generated private keys are processed strictly in short-lived temp files and deleted immediately after each request.

## Notes & Limitations

- Password-protected / encrypted PDFs (`/Encrypt`) cannot be signed until decrypted.
- Because the X.509 standard requires certificate serial numbers inside PDFs to be integers (displayed in hex `0-9`, `A-F`), the embedded certificate serial is 8 hex characters while the unique 8-character `A-Z`/`0-9` tracking serial is logged in `serial.txt` and appended to the PDF's `/Reason` field as `[SL: XXXXXXXX]`.
- Signatures generated without a third-party Certificate Authority (CA) are cryptographically valid for tamper detection, though desktop PDF viewers (such as Adobe Acrobat) will show them as *Self-Issued / Validity Unknown* until manually trusted.

## Configuration Constants

You can adjust limits at the top of `pdf_signer.php`:

```php
date_default_timezone_set('Asia/Dhaka');   // Timezone for logs & PDF timestamps
const MAX_UPLOAD_BYTES  = 20 * 1024 * 1024; // 20 MB max PDF size
const SIG_RESERVE_BYTES = 16384;            // 16 KB PKCS#7 container buffer
```

## License

MIT License

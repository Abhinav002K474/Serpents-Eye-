# Serpent's Eye — OSINT Investigation Workbench

**Serpent's Eye** is a lightweight, real-time OSINT and defensive investigation workbench with a sleek **Black & Green** web UI, inspired by PhoneInfoga's modular footprinting workflow.

---

## Features

- **Phone OSINT**
  - International number parsing & validation (`phonenumbers` / Google `libphonenumber`)
  - Country, region/location, carrier, line type (`MOBILE`, `VOIP`, `FIXED_LINE`, etc.), and timezone detection
  - Risk & anomaly signals + categorized **OSINT Footprinting Dorks**
  - Optional live integrations for **PhoneInfoga REST API** (`phoneinfoga serve --no-client`) and **Numverify**
- **Batch Phone Triage**
  - Screen up to 100 phone numbers at once for validity, VoIP indicators, and carrier distribution
- **Domain & IP Recon**
  - Live DNS & reverse DNS resolution
  - Live TLS/SSL certificate inspection (issuer, expiry, SANs)
  - Live HTTP security headers check (`HSTS`, `CSP`, `X-Frame-Options`)
  - Live GeoIP / ISP / ASN lookup (`ip-api.com`)
  - Live **RDAP Registration Telemetry** (`rdap.org`) and passive subdomain discovery (`crt.sh`)
- **Email & Username Footprinter**
  - **Email**: Disposable domain detection, Gravatar profile check, and live DNS-over-HTTPS `MX`, `SPF`, and `DMARC` security checks
  - **Username**: Concurrent live platform presence probing across 12 public developer/social platforms (`GitHub`, `GitLab`, `Reddit`, `HackerNews`, `Keybase`, `Dev.to`, `Medium`, `PyPI`, `npm`, `DockerHub`, `CodePen`, `Linktree`)
- **File Metadata & Hash Analyzer**
  - Computes `MD5`, `SHA-1`, and `SHA-256` hashes
  - Magic-byte file type detection
  - Extracts PNG `tEXt` chunks and basic JPEG EXIF IFD0 tags (`CameraMake`, `CameraModel`, `Software`, `DateTime`)
  - Direct hash lookup links for VirusTotal, Hybrid Analysis, and MalwareBazaar
- **Investigation Case Vault (SQLite)**
  - Save findings with risk levels, tags, and analyst notes
  - Search/filter saved cases and export structured Markdown (`.md`) reports

---

## Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the Server
```bash
python app.py --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000` in your browser.

### 3. Run Unit Tests
```bash
python -m unittest discover -s tests -v
```

---

## Project Structure

```text
app.py                      # CLI entry point
requirements.txt            # Python dependencies (phonenumbers)
serpents_eye/
  __init__.py
  database.py               # SQLite CaseVault & Markdown report exporter
  scanners.py               # Phone, Batch, Network, Identity, and File scanners
  server.py                 # ThreadingHTTPServer & JSON REST API
static/
  index.html                # Single-page workbench UI
  styles.css                # Black & Green theme
  app.js                    # Frontend controller
tests/
  test_serpents_eye.py      # Unit tests
```

---

> **Disclaimer:** Serpent's Eye is intended strictly for authorized OSINT research, defensive security, and fraud triage.

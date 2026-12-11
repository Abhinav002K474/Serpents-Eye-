"""OSINT & Reconnaissance scanners for Serpent's Eye."""

from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import struct
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

import phonenumbers
from phonenumbers import PhoneNumberType, carrier, geocoder, timezone as pn_timezone

LINE_TYPE_LABELS: dict[int, str] = {
    PhoneNumberType.FIXED_LINE: "FIXED_LINE",
    PhoneNumberType.MOBILE: "MOBILE",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "FIXED_LINE_OR_MOBILE",
    PhoneNumberType.TOLL_FREE: "TOLL_FREE",
    PhoneNumberType.PREMIUM_RATE: "PREMIUM_RATE",
    PhoneNumberType.SHARED_COST: "SHARED_COST",
    PhoneNumberType.VOIP: "VOIP",
    PhoneNumberType.PERSONAL_NUMBER: "PERSONAL_NUMBER",
    PhoneNumberType.PAGER: "PAGER",
    PhoneNumberType.UAN: "UAN",
    PhoneNumberType.VOICEMAIL: "VOICEMAIL",
    PhoneNumberType.UNKNOWN: "UNKNOWN",
}

DISPOSABLE_EMAIL_DOMAINS = {
    "mailinator.com",
    "guerrillamail.com",
    "10minutemail.com",
    "temp-mail.org",
    "yopmail.com",
    "throwawaymail.com",
    "trashmail.com",
    "getnada.com",
    "sharklasers.com",
}


def _http_get_json(url: str, timeout: float = 5.0, headers: dict[str, str] | None = None) -> dict[str, Any]:
    """Fetch JSON over HTTP(S) with a strict timeout and safe error handling."""
    req_headers = {"User-Agent": "SerpentsEye-OSINT/1.0"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw)


def _build_phone_dorks(e164: str, international: str, national: str, digits: str) -> list[dict[str, str]]:
    """Generate categorized OSINT footprinting links inspired by PhoneInfoga."""
    q_exact = urllib.parse.quote(f'"{e164}" OR "{international}" OR "{national}" OR "{digits}"')
    q_social = urllib.parse.quote(
        f'("{e164}" OR "{international}" OR "{digits}") '
        '(site:linkedin.com OR site:facebook.com OR site:instagram.com OR site:twitter.com OR site:x.com)'
    )
    q_leaks = urllib.parse.quote(
        f'("{e164}" OR "{digits}") (site:pastebin.com OR site:github.com OR site:ghostbin.co)'
    )
    q_docs = urllib.parse.quote(
        f'("{e164}" OR "{international}" OR "{national}") (filetype:pdf OR filetype:xlsx OR filetype:csv)'
    )
    q_reputation = urllib.parse.quote(f'"{e164}" OR "{digits}" scam OR spam OR caller')

    return [
        {
            "category": "Search Engines",
            "label": "Google Exact Footprints",
            "url": f"https://www.google.com/search?q={q_exact}",
        },
        {
            "category": "Search Engines",
            "label": "DuckDuckGo Exact Footprints",
            "url": f"https://duckduckgo.com/?q={q_exact}",
        },
        {
            "category": "Social & Messaging",
            "label": "Social Networks Dork",
            "url": f"https://www.google.com/search?q={q_social}",
        },
        {
            "category": "Social & Messaging",
            "label": "WhatsApp Direct Check",
            "url": f"https://wa.me/{digits}",
        },
        {
            "category": "Social & Messaging",
            "label": "Telegram Username/Link",
            "url": f"https://t.me/+{digits}",
        },
        {
            "category": "Exposure & Documents",
            "label": "Code & Paste Exposure",
            "url": f"https://www.google.com/search?q={q_leaks}",
        },
        {
            "category": "Exposure & Documents",
            "label": "Public Documents (PDF/XLSX/CSV)",
            "url": f"https://www.google.com/search?q={q_docs}",
        },
        {
            "category": "Reputation",
            "label": "Spam / Scam Mentions",
            "url": f"https://www.google.com/search?q={q_reputation}",
        },
    ]


def scan_phone(
    raw_number: str,
    default_region: str | None = None,
    phoneinfoga_url: str | None = None,
    numverify_key: str | None = None,
) -> dict[str, Any]:
    """Run local PhoneInfoga-style OSINT and optional external API enrichment."""
    cleaned = raw_number.strip()
    if not cleaned:
        raise ValueError("Phone number cannot be empty.")

    region_hint = default_region.strip().upper() if default_region and default_region.strip() else None
    try:
        parsed = phonenumbers.parse(cleaned, region_hint)
    except phonenumbers.NumberParseException as exc:
        raise ValueError(f"Could not parse phone number: {exc}") from exc

    is_valid = phonenumbers.is_valid_number(parsed)
    is_possible = phonenumbers.is_possible_number(parsed)
    num_type_code = phonenumbers.number_type(parsed)
    line_type = LINE_TYPE_LABELS.get(num_type_code, "UNKNOWN")

    e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    international = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    national = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
    rfc3966 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.RFC3966)
    digits_only = re.sub(r"\D", "", e164)

    region_code = phonenumbers.region_code_for_number(parsed) or "Unknown"
    location = geocoder.description_for_number(parsed, "en") or "Unknown"
    carrier_name = carrier.name_for_number(parsed, "en") or "Unknown / Unlisted"
    timezones = list(pn_timezone.time_zones_for_number(parsed))

    risk_signals: list[str] = []
    risk_level = "LOW"
    if not is_valid:
        risk_signals.append("Number fails strict carrier/numbering-plan validation.")
        risk_level = "MEDIUM"
    if line_type == "VOIP":
        risk_signals.append("VoIP line detected — frequently associated with virtual/disposable numbers.")
        risk_level = "MEDIUM"
    elif line_type == "PREMIUM_RATE":
        risk_signals.append("Premium-rate number detected — potential toll-fraud indicator.")
        risk_level = "HIGH"
    elif line_type == "UNKNOWN" and is_valid:
        risk_signals.append("Line type could not be classified locally.")

    if not risk_signals:
        risk_signals.append("No anomalous local numbering-plan indicators detected.")

    external: dict[str, Any] = {}

    # Optional Numverify API enrichment
    if numverify_key and numverify_key.strip():
        try:
            nv_url = (
                "http://apilayer.net/api/validate"
                f"?access_key={urllib.parse.quote(numverify_key.strip())}"
                f"&number={urllib.parse.quote(digits_only)}"
            )
            external["numverify"] = {"status": "ok", "data": _http_get_json(nv_url, timeout=6.0)}
        except Exception as exc:
            external["numverify"] = {"status": "error", "error": str(exc)}

    # Optional PhoneInfoga REST API bridge (e.g. http://localhost:5000)
    if phoneinfoga_url and phoneinfoga_url.strip():
        base = phoneinfoga_url.strip().rstrip("/")
        try:
            pi_url = f"{base}/api/numbers/{urllib.parse.quote(digits_only)}/scan/local"
            external["phoneinfoga"] = {"status": "ok", "data": _http_get_json(pi_url, timeout=6.0)}
        except Exception as exc:
            external["phoneinfoga"] = {"status": "error", "error": str(exc)}

    return {
        "target": e164,
        "input": cleaned,
        "valid": is_valid,
        "possible": is_possible,
        "country_code": f"+{parsed.country_code}",
        "region_code": region_code,
        "location": location,
        "carrier": carrier_name,
        "line_type": line_type,
        "timezones": timezones,
        "formats": {
            "e164": e164,
            "international": international,
            "national": national,
            "rfc3966": rfc3966,
            "digits_only": digits_only,
        },
        "risk_level": risk_level,
        "risk_signals": risk_signals,
        "dorks": _build_phone_dorks(e164, international, national, digits_only),
        "external": external,
    }


def scan_batch_phones(numbers_text: str, default_region: str | None = None) -> dict[str, Any]:
    """Scan multiple phone numbers separated by newlines or commas."""
    raw_items = [item.strip() for item in re.split(r"[\n,;]+", numbers_text) if item.strip()]
    if not raw_items:
        raise ValueError("Provide at least one phone number for batch analysis.")
    if len(raw_items) > 100:
        raise ValueError("Batch limit is 100 numbers per request.")

    results: list[dict[str, Any]] = []
    valid_count = 0
    voip_count = 0

    for item in raw_items:
        try:
            res = scan_phone(item, default_region=default_region)
            if res["valid"]:
                valid_count += 1
            if res["line_type"] == "VOIP":
                voip_count += 1
            results.append({"status": "ok", "data": res})
        except ValueError as exc:
            results.append({"status": "error", "input": item, "error": str(exc)})

    return {
        "total": len(raw_items),
        "valid_count": valid_count,
        "voip_count": voip_count,
        "results": results,
    }


def _doh_query(name: str, rtype: str) -> list[str]:
    """Query DNS-over-HTTPS (dns.google) for MX or TXT records."""
    url = (
        f"https://dns.google/resolve?name={urllib.parse.quote(name)}"
        f"&type={urllib.parse.quote(rtype)}"
    )
    try:
        data = _http_get_json(url, timeout=4.0)
        answers = data.get("Answer") or []
        return [str(ans.get("data", "")).strip('"') for ans in answers if ans.get("data")]
    except Exception:
        return []


def _rdap_lookup(target: str, is_ip: bool) -> dict[str, Any]:
    """Fetch registration metadata from RDAP (rdap.org)."""
    kind = "ip" if is_ip else "domain"
    url = f"https://rdap.org/{kind}/{urllib.parse.quote(target)}"
    try:
        data = _http_get_json(url, timeout=5.0)
        events = {
            ev.get("eventAction"): ev.get("eventDate")
            for ev in (data.get("events") or [])
            if ev.get("eventAction")
        }
        registrar = None
        for ent in data.get("entities") or []:
            if "registrar" in (ent.get("roles") or []):
                vcard = ent.get("vcardArray") or []
                if len(vcard) > 1:
                    for item in vcard[1]:
                        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                            registrar = item[3]
                            break
        return {
            "status": "ok",
            "name": data.get("name") or data.get("ldhName"),
            "handle": data.get("handle"),
            "registrar": registrar,
            "statuses": data.get("status") or [],
            "registered": events.get("registration"),
            "expires": events.get("expiration"),
        }
    except Exception as exc:
        return {"status": "unavailable", "error": str(exc)}


def _crtsh_subdomains(domain: str, limit: int = 30) -> list[str]:
    """Discover passive subdomains from crt.sh Certificate Transparency logs."""
    url = f"https://crt.sh/?q={urllib.parse.quote(f'%.{domain}')}&output=json"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SerpentsEye-OSINT/1.0"})
        with urllib.request.urlopen(req, timeout=6.0) as resp:
            entries = json.loads(resp.read().decode("utf-8", errors="replace"))
        found: set[str] = set()
        for entry in entries:
            name_val = str(entry.get("name_value", ""))
            for sub in name_val.splitlines():
                sub = sub.strip().lower().lstrip("*.")
                if sub and sub.endswith(domain.lower()) and sub != domain.lower():
                    found.add(sub)
                if len(found) >= limit:
                    break
            if len(found) >= limit:
                break
        return sorted(found)
    except Exception:
        return []


def scan_network(target: str) -> dict[str, Any]:
    """Perform Domain or IP reconnaissance: DNS, reverse DNS, TLS, HTTP, GeoIP, RDAP, Subdomains."""
    cleaned = target.strip()
    if not cleaned:
        raise ValueError("Target domain or IP cannot be empty.")

    # Strip scheme and path if user pasted a URL
    if "://" in cleaned:
        parsed_url = urllib.parse.urlparse(cleaned)
        host = parsed_url.hostname or cleaned
    else:
        host = cleaned.split("/")[0].split(":")[0].strip()

    is_ip = False
    try:
        ip_obj = ipaddress.ip_address(host)
        is_ip = True
        ip_version = f"IPv{ip_obj.version}"
    except ValueError:
        ip_version = None

    dns_records: list[str] = []
    reverse_dns: str | None = None
    geo_info: dict[str, Any] = {}
    tls_info: dict[str, Any] = {}
    http_info: dict[str, Any] = {}
    rdap_info: dict[str, Any] = {}
    subdomains: list[str] = []

    if is_ip:
        dns_records = [host]
        try:
            reverse_dns = socket.gethostbyaddr(host)[0]
        except Exception:
            reverse_dns = None
    else:
        try:
            addr_info = socket.getaddrinfo(host, None)
            dns_records = sorted({info[4][0] for info in addr_info})
            if dns_records:
                try:
                    reverse_dns = socket.gethostbyaddr(dns_records[0])[0]
                except Exception:
                    reverse_dns = None
        except Exception as exc:
            dns_records = [f"DNS resolution failed: {exc}"]

    primary_ip = dns_records[0] if dns_records and not dns_records[0].startswith("DNS resolution") else None

    # Public GeoIP / ASN lookup (graceful fallback if offline)
    if primary_ip:
        try:
            geo_info = _http_get_json(
                f"http://ip-api.com/json/{urllib.parse.quote(primary_ip)}"
                "?fields=status,country,regionName,city,isp,org,as,proxy,hosting,query",
                timeout=4.0,
            )
        except Exception as exc:
            geo_info = {"status": "unavailable", "error": str(exc)}

    rdap_info = _rdap_lookup(host, is_ip=is_ip)

    # TLS Certificate inspection & subdomains (for domains)
    if not is_ip:
        subdomains = _crtsh_subdomains(host)
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=4.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    subject = dict(x[0] for x in cert.get("subject", []))
                    issuer = dict(x[0] for x in cert.get("issuer", []))
                    sans = [val for kind, val in cert.get("subjectAltName", []) if kind == "DNS"]
                    not_after = cert.get("notAfter")
                    days_left = None
                    if not_after:
                        exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                            tzinfo=timezone.utc
                        )
                        days_left = (exp_dt - datetime.now(timezone.utc)).days
                    tls_info = {
                        "status": "ok",
                        "common_name": subject.get("commonName"),
                        "issuer": issuer.get("organizationName") or issuer.get("commonName"),
                        "not_after": not_after,
                        "days_remaining": days_left,
                        "san_count": len(sans),
                        "sans_preview": sans[:10],
                    }
        except Exception as exc:
            tls_info = {"status": "unavailable", "error": str(exc)}

        # HTTP Security Headers check
        try:
            req = urllib.request.Request(
                f"https://{host}",
                method="HEAD",
                headers={"User-Agent": "SerpentsEye-OSINT/1.0"},
            )
            with urllib.request.urlopen(req, timeout=4.0) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                http_info = {
                    "status_code": resp.status,
                    "server": hdrs.get("server", "Hidden / Unknown"),
                    "strict_transport_security": "strict-transport-security" in hdrs,
                    "content_security_policy": "content-security-policy" in hdrs,
                    "x_frame_options": hdrs.get("x-frame-options", "Missing"),
                }
        except Exception as exc:
            http_info = {"status": "unavailable", "error": str(exc)}

    dorks = [
        {
            "category": "Infrastructure",
            "label": "crt.sh Certificate Logs",
            "url": f"https://crt.sh/?q={urllib.parse.quote(host)}",
        },
        {
            "category": "Infrastructure",
            "label": "Shodan Host Search",
            "url": f"https://www.shodan.io/search?query={urllib.parse.quote(primary_ip or host)}",
        },
        {
            "category": "Reputation",
            "label": "VirusTotal Lookup",
            "url": f"https://www.virustotal.com/gui/search/{urllib.parse.quote(host)}",
        },
        {
            "category": "Search Engines",
            "label": "Google Site Index",
            "url": f"https://www.google.com/search?q=site:{urllib.parse.quote(host)}",
        },
    ]

    return {
        "target": host,
        "kind": ip_version if is_ip else "DOMAIN",
        "dns_records": dns_records,
        "reverse_dns": reverse_dns,
        "geo_info": geo_info,
        "rdap_info": rdap_info,
        "subdomains": subdomains,
        "tls_info": tls_info,
        "http_info": http_info,
        "dorks": dorks,
    }


def _probe_single_platform(platform: str, url: str) -> dict[str, str]:
    """Probe a single social/developer platform URL for username existence."""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) SerpentsEye/1.0",
            "Accept": "text/html,application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=4.0) as resp:
            status = "FOUND" if 200 <= resp.status < 300 else "UNKNOWN"
            return {"platform": platform, "url": url, "status": status}
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"platform": platform, "url": url, "status": "NOT_FOUND"}
        return {"platform": platform, "url": url, "status": f"HTTP_{exc.code}"}
    except Exception:
        return {"platform": platform, "url": url, "status": "UNKNOWN"}


def _probe_username_platforms(username: str) -> list[dict[str, str]]:
    """Concurrently check username presence across major public platforms."""
    u = urllib.parse.quote(username)
    targets = [
        ("GitHub", f"https://github.com/{u}"),
        ("GitLab", f"https://gitlab.com/{u}"),
        ("Reddit", f"https://www.reddit.com/user/{u}/about.json"),
        ("HackerNews", f"https://hacker-news.firebaseio.com/v0/user/{u}.json"),
        ("Keybase", f"https://keybase.io/{u}"),
        ("Dev.to", f"https://dev.to/{u}"),
        ("Medium", f"https://medium.com/@{u}"),
        ("PyPI", f"https://pypi.org/user/{u}/"),
        ("npm", f"https://www.npmjs.com/~{u}"),
        ("DockerHub", f"https://hub.docker.com/v2/users/{u}/"),
        ("CodePen", f"https://codepen.io/{u}"),
        ("Linktree", f"https://linktr.ee/{u}"),
    ]
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda item: _probe_single_platform(item[0], item[1]), targets))
    return results


def scan_identity(target: str) -> dict[str, Any]:
    """Analyze an email address (with MX/SPF/DMARC) or username (live platform probe)."""
    cleaned = target.strip()
    if not cleaned:
        raise ValueError("Email or username cannot be empty.")

    is_email = "@" in cleaned
    if is_email:
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", cleaned):
            raise ValueError("Invalid email address format.")
        local_part, domain = cleaned.lower().split("@", 1)
        is_disposable = domain in DISPOSABLE_EMAIL_DOMAINS
        md5_hash = hashlib.md5(cleaned.lower().encode("utf-8")).hexdigest()
        gravatar_url = f"https://www.gravatar.com/{md5_hash}.json"
        gravatar_profile: dict[str, Any] = {"found": False}
        try:
            gdata = _http_get_json(gravatar_url, timeout=4.0)
            entry = (gdata.get("entry") or [{}])[0]
            gravatar_profile = {
                "found": True,
                "display_name": entry.get("displayName"),
                "profile_url": entry.get("profileUrl"),
            }
        except Exception:
            gravatar_profile = {"found": False}

        # Live DNS MX, SPF, and DMARC checks
        mx_records = _doh_query(domain, "MX")
        txt_records = _doh_query(domain, "TXT")
        spf_records = [r for r in txt_records if r.lower().startswith("v=spf1")]
        dmarc_records = [r for r in _doh_query(f"_dmarc.{domain}", "TXT") if "v=dmarc1" in r.lower()]
        mail_security = {
            "accepts_mail": len(mx_records) > 0,
            "mx_records": mx_records[:5],
            "has_spf": len(spf_records) > 0,
            "spf_preview": spf_records[0] if spf_records else None,
            "has_dmarc": len(dmarc_records) > 0,
            "dmarc_preview": dmarc_records[0] if dmarc_records else None,
        }

        dorks = [
            {
                "category": "Search Engines",
                "label": "Google Exact Email",
                "url": f"https://www.google.com/search?q={urllib.parse.quote(f'\"{cleaned}\"')}",
            },
            {
                "category": "Exposure",
                "label": "GitHub Email Mentions",
                "url": f"https://github.com/search?q={urllib.parse.quote(cleaned)}&type=code",
            },
            {
                "category": "Reputation",
                "label": "HaveIBeenPwned Check",
                "url": f"https://haveibeenpwned.com/account/{urllib.parse.quote(cleaned)}",
            },
            {
                "category": "Avatar",
                "label": "Gravatar Profile",
                "url": f"https://www.gravatar.com/{md5_hash}",
            },
        ]

        return {
            "target": cleaned,
            "kind": "EMAIL",
            "local_part": local_part,
            "domain": domain,
            "is_disposable": is_disposable,
            "mail_security": mail_security,
            "gravatar_md5": md5_hash,
            "gravatar": gravatar_profile,
            "risk_level": "MEDIUM" if is_disposable else "LOW",
            "dorks": dorks,
        }

    # Username mode
    username = cleaned.lstrip("@")
    github_profile: dict[str, Any] = {"found": False}
    try:
        gh = _http_get_json(f"https://api.github.com/users/{urllib.parse.quote(username)}", timeout=4.0)
        github_profile = {
            "found": True,
            "name": gh.get("name"),
            "bio": gh.get("bio"),
            "public_repos": gh.get("public_repos"),
            "followers": gh.get("followers"),
            "html_url": gh.get("html_url"),
        }
    except Exception:
        github_profile = {"found": False}

    platform_checks = _probe_username_platforms(username)

    platforms = [
        ("GitHub", f"https://github.com/{urllib.parse.quote(username)}"),
        ("Reddit", f"https://www.reddit.com/user/{urllib.parse.quote(username)}"),
        ("X / Twitter", f"https://x.com/{urllib.parse.quote(username)}"),
        ("Instagram", f"https://www.instagram.com/{urllib.parse.quote(username)}/"),
        ("TikTok", f"https://www.tiktok.com/@{urllib.parse.quote(username)}"),
        ("Keybase", f"https://keybase.io/{urllib.parse.quote(username)}"),
        (
            "Google Exact Handle",
            f"https://www.google.com/search?q={urllib.parse.quote(f'\"{username}\"')}",
        ),
    ]
    dorks = [{"category": "Platforms", "label": name, "url": url} for name, url in platforms]

    return {
        "target": username,
        "kind": "USERNAME",
        "github": github_profile,
        "platform_checks": platform_checks,
        "risk_level": "INFO",
        "dorks": dorks,
    }


def _detect_magic_type(data: bytes) -> str:
    """Identify common file formats by magic bytes."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG Image"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG Image"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "GIF Image"
    if data.startswith(b"%PDF-"):
        return "PDF Document"
    if data.startswith(b"PK\x03\x04"):
        return "ZIP / Office Archive"
    if data.startswith(b"MZ"):
        return "Windows PE / Executable"
    if data.startswith(b"\x7fELF"):
        return "Linux ELF Binary"
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "WEBP Image"
    return "Binary / Text"


def _extract_png_text(data: bytes) -> dict[str, str]:
    """Extract tEXt metadata chunks from a PNG file."""
    meta: dict[str, str] = {}
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return meta
    pos = 8
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        chunk_type = data[pos + 4:pos + 8]
        chunk_data = data[pos + 8:pos + 8 + length]
        if chunk_type == b"tEXt" and b"\x00" in chunk_data:
            key, val = chunk_data.split(b"\x00", 1)
            meta[key.decode("latin-1", errors="replace")] = val.decode("latin-1", errors="replace")
        pos += 12 + length
        if chunk_type == b"IEND":
            break
    return meta


def _extract_jpeg_exif_basic(data: bytes) -> dict[str, str]:
    """Extract basic ASCII EXIF IFD0 tags (Make, Model, Software, DateTime) from JPEG."""
    tags_of_interest = {
        0x010F: "CameraMake",
        0x0110: "CameraModel",
        0x0131: "Software",
        0x0132: "DateTime",
        0x013B: "Artist",
    }
    meta: dict[str, str] = {}
    if not data.startswith(b"\xff\xd8"):
        return meta
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            break
        marker = data[pos + 1]
        if marker == 0xDA:  # Start of Scan
            break
        seg_len = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        seg_data = data[pos + 4:pos + 2 + seg_len]
        if marker == 0xE1 and seg_data.startswith(b"Exif\x00\x00"):
            tiff = seg_data[6:]
            if len(tiff) >= 8:
                endian = "<" if tiff[:2] == b"II" else ">"
                ifd_offset = struct.unpack(f"{endian}I", tiff[4:8])[0]
                if ifd_offset + 2 <= len(tiff):
                    count = struct.unpack(f"{endian}H", tiff[ifd_offset:ifd_offset + 2])[0]
                    for i in range(count):
                        entry_off = ifd_offset + 2 + i * 12
                        if entry_off + 12 > len(tiff):
                            break
                        tag_id, dtype, dcount, val_off = struct.unpack(
                            f"{endian}HHII", tiff[entry_off:entry_off + 12]
                        )
                        if tag_id in tags_of_interest and dtype == 2 and dcount > 0:
                            if dcount <= 4:
                                raw_bytes = tiff[entry_off + 8:entry_off + 8 + dcount]
                            else:
                                raw_bytes = tiff[val_off:val_off + dcount]
                            meta[tags_of_interest[tag_id]] = (
                                raw_bytes.rstrip(b"\x00").decode("utf-8", errors="replace").strip()
                            )
            break
        pos += 2 + seg_len
    return meta


def scan_file(filename: str, content_b64: str) -> dict[str, Any]:
    """Compute cryptographic hashes, detect file type, and extract image metadata."""
    if not content_b64:
        raise ValueError("File content cannot be empty.")
    try:
        raw = base64.b64decode(content_b64, validate=True)
    except Exception as exc:
        raise ValueError(f"Invalid base64 file payload: {exc}") from exc

    if len(raw) > 10 * 1024 * 1024:
        raise ValueError("File exceeds 10 MB analysis limit.")

    md5_hex = hashlib.md5(raw).hexdigest()
    sha1_hex = hashlib.sha1(raw).hexdigest()
    sha256_hex = hashlib.sha256(raw).hexdigest()
    magic_type = _detect_magic_type(raw)

    metadata: dict[str, str] = {}
    if magic_type == "PNG Image":
        metadata = _extract_png_text(raw)
    elif magic_type == "JPEG Image":
        metadata = _extract_jpeg_exif_basic(raw)

    dorks = [
        {
            "category": "Malware & Threat Intel",
            "label": "VirusTotal Hash Lookup",
            "url": f"https://www.virustotal.com/gui/file/{sha256_hex}",
        },
        {
            "category": "Malware & Threat Intel",
            "label": "Hybrid Analysis Search",
            "url": f"https://www.hybrid-analysis.com/search?query={sha256_hex}",
        },
        {
            "category": "Malware & Threat Intel",
            "label": "MalwareBazaar Hash Check",
            "url": f"https://bazaar.abuse.ch/browse.php?search=sha256%3A{sha256_hex}",
        },
    ]

    return {
        "target": filename or "uploaded_file",
        "size_bytes": len(raw),
        "magic_type": magic_type,
        "hashes": {
            "md5": md5_hex,
            "sha1": sha1_hex,
            "sha256": sha256_hex,
        },
        "metadata": metadata,
        "dorks": dorks,
    }

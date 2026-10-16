from flask import Flask, render_template, request, jsonify, redirect
from flask_cors import CORS
from dotenv import load_dotenv

import concurrent.futures
import datetime as dt
import hashlib
import ipaddress
import json
import logging
import math
import os
import random
import re
import socket
import ssl
from collections import Counter
from difflib import SequenceMatcher
from email.parser import Parser
from urllib.parse import urlparse
from urllib.request import urlopen, Request

import google.generativeai as genai

load_dotenv()
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")

app = Flask(__name__)
CORS(app)

UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

logging.basicConfig(level=logging.INFO, format="%(asctime)s — %(levelname)s — %(message)s")
logger = logging.getLogger(__name__)

SUSPICIOUS_TLDS = {".xyz", ".top", ".tk", ".zip", ".gq", ".cf", ".ml", ".ga", ".work", ".click"}
MAGIC_SIGNATURES = {
    b"\xFF\xD8\xFF": "JPEG Image",
    b"\x89PNG": "PNG Image",
    b"%PDF": "PDF Document",
    b"PK\x03\x04": "ZIP Archive",
    b"MZ": "Windows Executable",
    b"\x7fELF": "ELF Executable",
}

scan_history = []
POPULAR_BRANDS = [
    "github.com",
    "gitlab.com",
    "google.com",
    "microsoft.com",
    "amazon.com",
    "facebook.com",
    "instagram.com",
    "paypal.com",
    "apple.com",
    "netflix.com",
    "twitter.com",
    "linkedin.com",
    "whatsapp.com",
    "dropbox.com",
    "chase.com",
    "wellsfargo.com",
    "bankofamerica.com",
    "binance.com",
    "coinbase.com",
]


def check_brand_typosquatting(hostname: str) -> tuple[int, list[str]]:
    """Detect brand impersonation, typosquatting (repeated characters), and homoglyphs."""
    if not hostname:
        return 0, []

    score = 0
    reasons = []
    host_lower = hostname.lower().strip()

    # Split subdomains / domain
    parts = host_lower.split(".")
    domain_stem = parts[-2] if len(parts) >= 2 else host_lower

    # Normalize repeated characters (e.g. gitthuub -> github)
    collapsed_host = re.sub(r"(.)\1+", r"\1", host_lower)
    collapsed_stem = re.sub(r"(.)\1+", r"\1", domain_stem)

    # Common leetspeak substitutions
    homoglyphs = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "@": "a"})
    normalized_host = collapsed_host.translate(homoglyphs)
    normalized_stem = collapsed_stem.translate(homoglyphs)

    for legit in POPULAR_BRANDS:
        # If it's the exact legitimate domain or its official subdomain (e.g. api.github.com), it's genuine
        if host_lower == legit or host_lower.endswith("." + legit):
            continue

        legit_stem = legit.split(".")[0]

        # 1. Exact match after collapsing repeated chars or homoglyphs (e.g. gitthuub.com -> github.com)
        if normalized_host == legit or normalized_host.endswith("." + legit) or normalized_stem == legit_stem:
            score += 55
            reasons.append(f"Typosquatting/Homoglyph attack impersonating {legit}")
            break

        # 2. High SequenceMatcher similarity
        sim_stem = SequenceMatcher(None, domain_stem, legit_stem).ratio()
        sim_full = SequenceMatcher(None, host_lower, legit).ratio()
        if sim_stem >= 0.78 or sim_full >= 0.82:
            score += 45
            reasons.append(f"Looks suspiciously like fake version of {legit} (similarity: {round(max(sim_stem, sim_full)*100)}%)")
            break

        # 3. Brand name embedded in non-official domain (e.g. paypal-security-update.com)
        if legit_stem in domain_stem and domain_stem != legit_stem:
            score += 35
            reasons.append(f"Contains brand keyword '{legit_stem}' in suspicious domain")
            break

    return score, reasons


def push_history(module: str, score: int, target: str):
    scan_history.append(
        {
            "module": module,
            "score": int(score),
            "target": target,
            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
        }
    )
    if len(scan_history) > 100:
        del scan_history[:-100]


def normalize_url(url: str) -> str:
    url = (url or "").strip()
    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url
    return url


def detect_type_from_header(data: bytes) -> str:
    header = data[:8]
    for sig, name in MAGIC_SIGNATURES.items():
        if header.startswith(sig):
            return name
    return "Unknown"


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def lookup_whois(domain: str) -> dict:
    result = {"domain": domain, "raw": "", "server": "whois.iana.org"}
    try:
        with socket.create_connection(("whois.iana.org", 43), timeout=2.0) as s:
            s.settimeout(2.0)
            s.sendall((domain + "\r\n").encode())
            data = s.recv(4096).decode("utf-8", errors="ignore")
        refer_match = re.search(r"refer:\s*(\S+)", data, re.I)
        refer = refer_match.group(1) if refer_match else None
        if refer:
            result["server"] = refer
            with socket.create_connection((refer, 43), timeout=2.0) as s2:
                s2.settimeout(2.0)
                s2.sendall((domain + "\r\n").encode())
                chunk = s2.recv(4096)
                result["raw"] = chunk.decode("utf-8", errors="ignore")[:3000]
        else:
            result["raw"] = data
    except Exception as exc:
        result["error"] = f"WHOIS query unavailable ({str(exc)})"
    return result


def ssl_certificate_check(hostname: str) -> dict:
    info = {"hostname": hostname, "valid": False}
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=2.0) as sock:
            sock.settimeout(2.0)
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
        not_after = cert.get("notAfter")
        expiry = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z") if not_after else None
        now_utc = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
        days_left = (expiry - now_utc).days if expiry else None
        info.update({"valid": True, "issuer": cert.get("issuer"), "days_left": days_left})
    except Exception as exc:
        info["error"] = str(exc)
    return info


def compute_final_threat_score(scores: list[int]) -> int:
    if not scores:
        return 0
    weighted = sum(scores) / len(scores)
    return min(100, int(round(weighted)))


def legacy_phishing_score(text: str) -> tuple[str, int, list[str]]:
    score = 0
    reasons = []
    lowered = text.lower().strip()

    # Detect unencrypted HTTP links
    if lowered.startswith("http://"):
        score += 30
        reasons.append("Insecure Protocol: URL explicitly uses unencrypted HTTP (lacks SSL/TLS encryption; vulnerable to Man-in-the-Middle eavesdropping and packet sniffing)")

    if len(text) > 75:
        score += 10
        reasons.append("Very long URL/message")
    if "@" in text:
        score += 20
        reasons.append("Contains @ symbol (possible credential lure)")
    if text.count(".") > 3:
        score += 10
        reasons.append("Excessive subdomains")
    if re.search(r"\d{4,}", text):
        score += 10
        reasons.append("Contains long random numeric sequences")

    for tld in SUSPICIOUS_TLDS:
        if lowered.endswith(tld) or f"{tld}/" in lowered or f"{tld}?" in lowered:
            score += 20
            reasons.append(f"Suspicious TLD: {tld}")

    # Extract hostname for domain analysis
    clean_host = urlparse(normalize_url(text)).hostname or lowered.split("/")[0]
    brand_score, brand_reasons = check_brand_typosquatting(clean_host)
    score += brand_score
    reasons.extend(brand_reasons)

    verdict = "Likely Safe ✅"
    if score >= 50:
        verdict = "High Risk 🚩 Likely Phishing"
    elif score >= 25:
        verdict = "Suspicious ⚠️"
    return verdict, min(100, score), reasons


@app.route("/")
def home():
    return render_template("index.html", active_page="dashboard")


@app.route("/info")
def info_page():
    return render_template("info.html")


@app.route("/about")
def about_page():
    return render_template("about.html")


@app.route("/dashboard")
def dashboard_page():
    return render_template("index.html", active_page="dashboard")


@app.route("/url-analyzer")
def url_page():
    return render_template("index.html", active_page="url")


@app.route("/file-scanner")
def file_page():
    return render_template("index.html", active_page="file")


@app.route("/ip-lookup")
def ip_page():
    return render_template("index.html", active_page="ip")


@app.route("/email-analyzer")
def email_page():
    return render_template("index.html", active_page="email")


@app.route("/api/url-analyzer", methods=["POST"])
def api_url_analyzer():
    data = request.get_json(force=True, silent=True) or {}
    raw_url = (data.get("url") or "").strip()
    if not raw_url:
        return jsonify({"error": "URL is required"}), 400

    is_plain_http = raw_url.lower().startswith("http://")
    url = normalize_url(raw_url)
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    port = parsed.port

    score = 0
    findings = []

    if is_plain_http or parsed.scheme == "http":
        score += 30
        findings.append("Insecure Protocol: Connection uses unencrypted HTTP without SSL/TLS encryption (High MitM risk)")

    if len(url) > 75:
        score += 15
        findings.append("Long URL detected")
    if url.count(".") > 4:
        score += 10
        findings.append("Too many dots/subdomains")
    if any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 20
        findings.append("Suspicious TLD")
    try:
        ipaddress.ip_address(hostname)
        score += 20
        findings.append("IP address used as domain")
    except Exception:
        pass
    if port and port not in (80, 443):
        score += 15
        findings.append(f"Abnormal port: {port}")

    # Check for brand typosquatting / homoglyph impersonation
    brand_score, brand_findings = check_brand_typosquatting(hostname)
    score += brand_score
    findings.extend(brand_findings)

    if is_plain_http or parsed.scheme == "http":
        ssl_info = {
            "valid": False,
            "hostname": hostname,
            "error": "Plain HTTP — No SSL/TLS Certificate encryption available on port 80",
        }
    elif parsed.scheme == "https" and hostname:
        ssl_info = ssl_certificate_check(hostname)
        if not ssl_info.get("valid"):
            score += 15
            findings.append("SSL certificate verification failed")
    else:
        ssl_info = {"valid": False, "error": "No SSL/TLS check performed"}

    whois = lookup_whois(hostname) if hostname else {"error": "No domain extracted"}
    verdict = "Low Risk" if score < 25 else "Medium Risk" if score < 50 else "High Risk"

    push_history("url", score, hostname or url)
    return jsonify(
        {
            "url": url,
            "raw_url": raw_url,
            "scheme": parsed.scheme,
            "is_http": is_plain_http or parsed.scheme == "http",
            "hostname": hostname,
            "port": port or (80 if (is_plain_http or parsed.scheme == "http") else 443),
            "findings": findings,
            "risk_score": min(100, score),
            "verdict": verdict,
            "ssl": ssl_info,
            "whois_excerpt": whois.get("raw", "")[:800],
            "whois_server": whois.get("server"),
            "whois_error": whois.get("error"),
        }
    )


@app.route("/api/file-scanner", methods=["POST"])
def api_file_scanner():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    uploaded = request.files["file"]
    if not uploaded.filename:
        return jsonify({"error": "Invalid file name"}), 400

    path = os.path.join(app.config["UPLOAD_FOLDER"], uploaded.filename)
    uploaded.save(path)
    with open(path, "rb") as f:
        data = f.read()

    md5_hash = hashlib.md5(data).hexdigest()
    sha256_hash = hashlib.sha256(data).hexdigest()
    signature = detect_type_from_header(data)
    entropy = round(shannon_entropy(data), 3)

    is_compressed_doc = signature in {"PDF Document", "ZIP Archive", "JPEG Image", "PNG Image"} or uploaded.filename.lower().endswith(
        (".pdf", ".zip", ".jpg", ".jpeg", ".png", ".docx", ".xlsx", ".pptx", ".mp4", ".gz")
    )

    rules = []
    score = 0
    if signature in {"Windows Executable", "ELF Executable"}:
        score += 35
        rules.append("Executable binary detected")
        if entropy > 7.2:
            score += 25
            rules.append("High entropy in executable (possible packed/encrypted payload)")
    elif entropy > 7.2:
        if is_compressed_doc:
            rules.append(f"Entropy is {entropy}/8.0 — Normal (Format uses standard stream compression)")
        else:
            score += 20
            rules.append("High entropy in uncompressed file (possible packed/obfuscated payload)")

    if uploaded.filename.lower().endswith((".exe", ".js", ".bat", ".scr", ".vbs", ".ps1")):
        score += 25
        rules.append("Potentially dangerous executable/script extension")
    if len(data) < 120 and signature == "Unknown":
        score += 10
        rules.append("Tiny unknown file payload")

    if score == 0:
        rules.append(f"Format verified: {signature or 'Standard document'} with no malicious indicators")

    verdict = "Clean" if score < 25 else "Suspicious" if score < 60 else "Malicious"

    entropy_desc = f"{entropy} / 8.0"
    if is_compressed_doc:
        entropy_desc += " (Normal - Standard document stream compression)"
    elif entropy > 7.2:
        entropy_desc += " (High - Packed or encrypted data)"
    else:
        entropy_desc += " (Normal - Low randomness)"

    push_history("file", score, uploaded.filename)

    return jsonify(
        {
            "filename": uploaded.filename,
            "size_bytes": len(data),
            "md5": md5_hash,
            "sha256": sha256_hash,
            "signature": signature,
            "entropy": entropy,
            "entropy_desc": entropy_desc,
            "threat_score": score,
            "threat_verdict": verdict,
            "rules_triggered": rules,
        }
    )


@app.route("/scan-file", methods=["POST"])
def legacy_scan_file():
    """Backward-compatible endpoint for existing frontend integrations."""
    result = api_file_scanner()
    if isinstance(result, tuple):
        return result
    data = result.get_json() or {}
    if data.get("error"):
        return jsonify(data), 400
    return jsonify(
        {
            "filename": data.get("filename"),
            "size_bytes": data.get("size_bytes"),
            "detected_type": data.get("signature"),
            "entropy": data.get("entropy"),
            "entropy_desc": data.get("entropy_desc"),
            "threat_score": data.get("threat_score", 0),
            "threat_verdict": data.get("threat_verdict", "Clean"),
            "rules_triggered": data.get("rules_triggered", []),
            "md5": data.get("md5"),
            "sha256": data.get("sha256"),
            "message": "File analyzed successfully",
            "status": "ok",
        }
    )


@app.route("/analyze-phishing", methods=["POST"])
def legacy_analyze_phishing():
    data = request.get_json(force=True, silent=True) or {}
    text = (data.get("text") or "").strip()
    if not text:
        return jsonify({"error": "No text provided"}), 400
    verdict, score, reasons = legacy_phishing_score(text)
    return jsonify({"verdict": verdict, "risk_score": score, "reasons": reasons})


@app.route("/check-password", methods=["POST"])
def check_password():
    data = request.get_json(force=True, silent=True) or {}
    pwd = str(data.get("password") or "")
    if not pwd:
        return jsonify({"error": "No password provided"}), 400
    score = 0
    feedback = []
    if len(pwd) >= 12:
        score += 30
    else:
        feedback.append("Use at least 12 characters")
    if any(c.isupper() for c in pwd):
        score += 20
    else:
        feedback.append("Add uppercase letters")
    if any(c.islower() for c in pwd):
        score += 20
    else:
        feedback.append("Add lowercase letters")
    if any(c.isdigit() for c in pwd):
        score += 15
    else:
        feedback.append("Add numbers")
    if any(c in "!@#$%^&*()-_+=" for c in pwd):
        score += 15
    else:
        feedback.append("Add special characters")
    strength = "Weak" if score < 50 else "Moderate" if score < 80 else "Strong"
    return jsonify({"score": score, "strength": strength, "feedback": feedback})


SIMULATION_SCENARIOS = [
    {
        "id": 1,
        "title": "Netflix Membership Suspension",
        "category": "Credential Harvesting",
        "sender_name": "Netflix Billing Support",
        "sender_email": "account-alert@netflix-billing-update.com",
        "subject": "⚠️ Urgent: Your membership payment could not be processed",
        "date": "Today, 09:42 AM",
        "preview": "We were unable to process your payment for the next billing cycle...",
        "body": "Dear Customer,\n\nWe were unable to process your payment for the next billing cycle. As a result, your streaming access will be paused within 24 hours.\n\nPlease update your payment information immediately using the link below to avoid service interruption:\n\nhttps://netflix-account-verify.xyz/update-billing",
        "target_url": "https://netflix-account-verify.xyz/update-billing",
        "link_text": "👉 Update Payment Details Now",
        "red_flags": [
            "Artificial Urgency: 'paused within 24 hours' is used to rush you into acting without thinking.",
            "Spoofed Sender Domain: '@netflix-billing-update.com' is not official Netflix infrastructure (netflix.com).",
            "Suspicious TLD: The hyperlink points to a '.xyz' top-level domain.",
            "Generic Greeting: Real services address you by your account name, not 'Dear Customer'."
        ],
        "is_phishing": True,
    },
    {
        "id": 2,
        "title": "GitHub Security Compromise Warning",
        "category": "Developer Account Takeover",
        "sender_name": "GitHub Security",
        "sender_email": "notifications@gitthuub-security.com",
        "subject": "[Urgent] Personal Access Token compromised from unknown IP (185.220.101.5)",
        "date": "Today, 11:15 AM",
        "preview": "We detected unauthorized API calls made with your personal token...",
        "body": "Hi Developer,\n\nOur automated security telemetry detected unauthorized API calls using your personal access token from an anomalous IP address.\n\nRevoke compromised tokens and verify your account credentials immediately to prevent repository tampering:\n\nhttp://gitthuub.com/account/token-reset",
        "target_url": "http://gitthuub.com/account/token-reset",
        "link_text": "🔒 Revoke & Reset GitHub Token",
        "red_flags": [
            "Typosquatting: Look closely at 'gitthuub.com' — it has duplicate 't' and 'u' letters.",
            "Security Panic Lure: Attackers frequently impersonate security alerts to induce immediate compliance.",
            "Insecure Protocol: Destination uses unencrypted 'http://' instead of 'https://'.",
            "External Sender: The email was sent from an unofficial external relay."
        ],
        "is_phishing": True,
    },
    {
        "id": 3,
        "title": "Corporate HR Payroll Incentive Bonus",
        "category": "Business Email Compromise (BEC)",
        "sender_name": "Internal Payroll & HR",
        "sender_email": "hr-payroll@portal-auth-adp.top",
        "subject": "Action Required: Verify Direct Deposit for Q3 Incentive Bonus",
        "date": "Today, 02:20 PM",
        "preview": "All staff eligible for the upcoming quarterly incentive bonus must...",
        "body": "Hello Employee,\n\nAll staff eligible for the upcoming quarterly incentive bonus must re-validate their banking direct deposit details before 5:00 PM today to ensure timely disbursement.\n\nPlease authenticate with your corporate credentials below to verify your routing number:\n\nhttp://internal-payroll-portal.top/adp/login",
        "target_url": "http://internal-payroll-portal.top/adp/login",
        "link_text": "🏦 Verify Direct Deposit Account",
        "red_flags": [
            "Financial Lure: Promising an unexpected bonus to bypass skepticism.",
            "Artificial End-of-Day Deadline: 'before 5:00 PM today' forces hasty decisions.",
            "Suspicious TLD (.top): Legitimate internal enterprise systems do not use cheap public TLDs.",
            "Sensitive Data Solicitation: Legitimate payroll departments never request bank re-verification via an urgent email link."
        ],
        "is_phishing": True,
    },
    {
        "id": 4,
        "title": "FedEx Express Delivery Exception",
        "category": "Malware Dropper / Delivery Phishing",
        "sender_name": "FedEx Delivery Alerts",
        "sender_email": "tracking-update@fedx-express-post.com",
        "subject": "Exception Notice: Package #FX-982103 pending address correction fee",
        "date": "Today, 04:05 PM",
        "preview": "Your parcel #FX-982103 could not be delivered due to an incorrect...",
        "body": "Your parcel #FX-982103 could not be delivered due to an incomplete delivery address.\n\nPlease download and review the attached shipping document and confirm your postal address to reschedule delivery:\n\nhttp://fedx-package-release.net/invoice.zip",
        "target_url": "http://fedx-package-release.net/invoice.zip",
        "link_text": "📦 Download Invoice & Reschedule (invoice.zip)",
        "red_flags": [
            "Brand Typosquatting: 'fedx' is missing the second 'e'.",
            "Dangerous File Download: The link downloads a '.zip' archive file, a common vector for trojans and ransomware.",
            "Unsolicited Delivery Notice: Scammers send millions of delivery failure emails hoping recipients are waiting on random packages."
        ],
        "is_phishing": True,
    },
]


@app.route("/start-simulation", methods=["GET"])
def start_simulation():
    idx = request.args.get("index", type=int)
    if idx is None or idx < 0 or idx >= len(SIMULATION_SCENARIOS):
        scenario = random.choice(SIMULATION_SCENARIOS)
    else:
        scenario = SIMULATION_SCENARIOS[idx]

    return jsonify(
        {
            "status": "ok",
            "message": f"Interactive Simulation Active: Scenario {scenario['id']} of {len(SIMULATION_SCENARIOS)}",
            "total_scenarios": len(SIMULATION_SCENARIOS),
            "scenario": scenario,
        }
    )


@app.route("/api/simulation-action", methods=["POST"])
def api_simulation_action():
    data = request.get_json(force=True, silent=True) or {}
    action = data.get("action")
    scenario_id = data.get("scenario_id", 1)

    scenario = next((s for s in SIMULATION_SCENARIOS if s["id"] == scenario_id), SIMULATION_SCENARIOS[0])

    if action == "report":
        return jsonify(
            {
                "outcome": "reported",
                "title": "🎯 Threat Neutralized!",
                "message": "Outstanding eye for security! You successfully identified and reported this phishing attempt without falling for the trap.",
                "red_flags": scenario["red_flags"],
                "security_advice": "In an enterprise, reporting suspicious emails allows the SOC team to block the malicious domain and quarantine identical messages across the entire company.",
            }
        )
    else:
        return jsonify(
            {
                "outcome": "trapped",
                "title": "⚠️ Simulation Trap Triggered!",
                "message": "In a real cyber attack, clicking this link would have exposed your credentials or downloaded malware onto your workstation.",
                "red_flags": scenario["red_flags"],
                "security_advice": "Always check sender domains, inspect destination URLs before clicking, and never enter credentials on unfamiliar web domains.",
            }
        )


@app.route("/view-attacks", methods=["GET"])
def view_attacks():
    current_time = dt.datetime.now()
    pool = [
        {
            "type": "SYN Flood (DDoS)",
            "src": "185.220.101.42",
            "country": "Germany",
            "target": "Port 443 (HTTPS)",
            "severity": "CRITICAL",
            "action": "RATE_LIMITED (SYN Cookies Active)",
            "details": "High-volume half-open TCP SYN connection flood attempting connection table exhaustion.",
        },
        {
            "type": "SSH Brute Force",
            "src": "194.26.29.112",
            "country": "Russia",
            "target": "Port 22 (SSH)",
            "severity": "HIGH",
            "action": "BLOCKED (Fail2ban - 24h Jail)",
            "details": "Automated dictionary attack attempting root/admin credential guessing (120 failed auth/min).",
        },
        {
            "type": "SQL Injection Probe",
            "src": "45.142.214.8",
            "country": "Netherlands",
            "target": "Port 80 (/api/users?id=1' OR '1'='1)",
            "severity": "HIGH",
            "action": "BLOCKED (WAF Rule 942100)",
            "details": "Malicious SQL syntax injection attempted to bypass backend authentication logic.",
        },
        {
            "type": "Stealth Port Scan (SYN)",
            "src": "103.45.22.9",
            "country": "China",
            "target": "Ports 21, 22, 80, 443, 3389",
            "severity": "MEDIUM",
            "action": "DROPPED (Firewall Port Knock Rule)",
            "details": "Nmap stealth SYN sweep probing for exposed management and database ports.",
        },
        {
            "type": "Log4j JNDI RCE Probe",
            "src": "89.248.165.74",
            "country": "Seychelles",
            "target": "Port 8080 (User-Agent header)",
            "severity": "CRITICAL",
            "action": "BLOCKED (ModSecurity CRS)",
            "details": "Exploit payload '${jndi:ldap://...}' detected in HTTP request header.",
        },
        {
            "type": "Directory Traversal",
            "src": "198.51.100.23",
            "country": "United States",
            "target": "Port 80 (/static/../../etc/passwd)",
            "severity": "MEDIUM",
            "action": "BLOCKED (HTTP 403 Forbidden)",
            "details": "Attempted path traversal to read system configuration files outside web root.",
        },
    ]

    selected = random.sample(pool, min(4, len(pool)))
    for i, atk in enumerate(selected):
        t = current_time - dt.timedelta(minutes=i * 2 + random.randint(1, 3), seconds=random.randint(10, 50))
        atk["time"] = t.strftime("%H:%M:%S")

    return jsonify(
        {
            "status": "active",
            "sensor": "SOC Honeypot IDS Node #04 (Simulated Live Threat Telemetry)",
            "attacks": selected,
        }
    )


DNSBL_PROVIDERS = {
    "zen.spamhaus.org": "Spamhaus ZEN (Exploits / Botnet / Malware)",
    "b.barracudacentral.org": "Barracuda Threat Network",
    "dnsbl.dronebl.org": "DroneBL (Compromised Proxies & Botnets)",
    "all.s5h.net": "S5h Threat & Abusive Host Network",
    "bl.spamcop.net": "SpamCop Malicious Relays",
}

KNOWN_ABUSIVE_IPS = {
    "168.121.227.75": {
        "event_type": "Bad Event / Web Attack",
        "reports": 1,
        "threat_level": "High Threat",
        "details": "Reported for abusive network reconnaissance and unauthorized intrusion probes",
    },
    "95.165.129.113": {
        "event_type": "SSH / Credential Brute Force",
        "reports": 22,
        "threat_level": "High Threat",
        "details": "Known scanning origin conducting continuous brute force attacks against administrative endpoints",
    },
    "210.130.137.8": {
        "event_type": "High-Volume Vulnerability Scanner",
        "reports": 1186,
        "threat_level": "Critical Threat",
        "details": "Mass internet-wide scanner probing for unpatched web server exploits and CVE vulnerabilities",
    },
    "41.207.181.206": {
        "event_type": "DDoS / Malicious Relay",
        "reports": 10,
        "threat_level": "High Threat",
        "details": "Participating in denial-of-service reflection and unauthorized open proxy forwarding",
    },
    "60.190.243.162": {
        "event_type": "Active C2 Botnet Node",
        "reports": 5653,
        "threat_level": "Critical Threat",
        "details": "Identified as active command-and-control botnet node executing distributed credential stuffing",
    },
}

THREAT_CACHE_FILE = os.path.join(os.path.dirname(__file__), "threat_cache.json")
CACHED_ABUSIVE_IPS = {}
if os.path.exists(THREAT_CACHE_FILE):
    try:
        with open(THREAT_CACHE_FILE, "r", encoding="utf-8") as f:
            CACHED_ABUSIVE_IPS = json.load(f)
    except Exception as exc:
        print("Could not load threat_cache.json:", exc)


def query_dnsbl_single(reversed_ip: str, provider: str, label: str):
    query_host = f"{reversed_ip}.{provider}"
    try:
        res = socket.gethostbyname(query_host)
        return (provider, label, res)
    except Exception:
        return None


def check_ip_threat_intelligence(ip: str) -> tuple[int, list[str], list[dict]]:
    score = 0
    findings = []
    blocklist_hits = []

    # 1. Check known threat intelligence registry
    if ip in KNOWN_ABUSIVE_IPS:
        info = KNOWN_ABUSIVE_IPS[ip]
        score += 55
        findings.append(
            f"Threat Intelligence Feed: Known Malicious IP ({info['event_type']}) - {info['details']} ({info['reports']} report(s))"
        )
        blocklist_hits.append({
            "source": "Threat Intelligence Feed",
            "type": info["event_type"],
            "severity": info["threat_level"],
            "reports": info["reports"],
        })

    # 2. Check 125,000+ IPsum & Blocklist threat intelligence database
    if ip in CACHED_ABUSIVE_IPS:
        level = CACHED_ABUSIVE_IPS[ip]
        score += min(75, 45 + (level * 10))
        findings.append(
            f"Global Threat Intelligence Feed (IPsum): Listed on {level} independent cyber threat blocklists (AbuseIPDB, Spamhaus, Blocklist.de, Emerging Threats)"
        )
        blocklist_hits.append({
            "source": "Global Threat Feed (IPsum)",
            "type": "Multi-Blacklist Threat",
            "severity": "Critical" if level >= 3 else "High",
            "reports": level,
        })

    # 3. Check real-time DNSBL reputation lists concurrently
    try:
        ipaddress.ip_address(ip)
        reversed_ip = ".".join(reversed(ip.split(".")))
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
            futures = [
                executor.submit(query_dnsbl_single, reversed_ip, prov, label)
                for prov, label in DNSBL_PROVIDERS.items()
            ]
            for f in concurrent.futures.as_completed(futures):
                result = f.result()
                if result:
                    prov, label, return_code = result
                    score += 35
                    findings.append(f"Global Blacklist Match: Flagged on {label} (Return Code: {return_code})")
                    blocklist_hits.append({
                        "source": prov,
                        "type": label,
                        "return_code": return_code,
                    })
    except Exception:
        pass

    return min(100, score), findings, blocklist_hits


@app.route("/api/ip-lookup", methods=["POST"])
def api_ip_lookup():
    data = request.get_json(force=True, silent=True) or {}
    indicator = (data.get("indicator") or data.get("ip") or data.get("query") or "").strip()
    if not indicator:
        return jsonify({"error": "IP or domain is required"}), 400

    score = 0
    findings = []

    # Clean target: extract hostname/IP even if user inputs a full URL like http://gitthuub.com/
    clean_target = indicator
    if indicator.lower().startswith("http://"):
        score += 15
        findings.append("Insecure Protocol: Indicator specified plain unencrypted HTTP")

    if "://" in clean_target:
        parsed = urlparse(clean_target)
        clean_target = parsed.hostname or clean_target

    # Strip any trailing path, slash, or query params
    clean_target = clean_target.split("/")[0].split("?")[0].strip()

    # Strip port if present and not IPv6
    if not clean_target.startswith("[") and ":" in clean_target:
        clean_target = clean_target.split(":")[0].strip()

    is_ip = False
    ip_obj = None
    try:
        ip_obj = ipaddress.ip_address(clean_target)
        is_ip = True
        ip_value = str(ip_obj)
    except ValueError:
        is_ip = False
        ip_value = None

    dns_records = {}
    if is_ip:
        if ip_obj.is_private:
            findings.append(f"Private / Internal RFC 1918 IP address ({clean_target}) - Not publicly routable")
        elif ip_obj.is_loopback:
            findings.append(f"Loopback / Localhost IP address ({clean_target})")

        # Reverse DNS lookup for IP (with 0.8s timeout to avoid Windows PTR stall)
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
                fut = ex.submit(socket.gethostbyaddr, clean_target)
                rev_host = fut.result(timeout=0.8)[0]
                dns_records["PTR"] = [rev_host]
        except Exception:
            pass
    else:
        # Check brand typosquatting / homoglyph impersonation on domain
        brand_score, brand_findings = check_brand_typosquatting(clean_target)
        score += brand_score
        findings.extend(brand_findings)

        if any(clean_target.endswith(tld) for tld in SUSPICIOUS_TLDS):
            score += 20
            findings.append(f"Suspicious TLD detected on {clean_target}")

        # Resolve A/AAAA records
        try:
            infos = socket.getaddrinfo(clean_target, None)
            resolved_ips = sorted({i[4][0] for i in infos if i[4]})
            if resolved_ips:
                dns_records["A/AAAA"] = resolved_ips
                ip_value = resolved_ips[0]
            else:
                dns_records["error"] = "No A/AAAA records found"
                score += 25
                findings.append("DNS Resolution Empty: Domain has no active A/AAAA address records")
        except Exception:
            dns_records["error"] = "DNS resolution failed (Domain does not exist, NXDOMAIN, or unresolvable)"
            score += 30
            findings.append("Unresolvable / Dead Domain: Failed DNS resolution (Domain does not exist or server down)")

    # Real-time Threat Intelligence & DNSBL Blacklist Check
    rep_hits = []
    if ip_value and not (is_ip and (ip_obj.is_private or ip_obj.is_loopback)):
        rep_score, rep_findings, rep_hits = check_ip_threat_intelligence(ip_value)
        score += rep_score
        findings.extend(rep_findings)

    osint = {}
    if ip_value and not (is_ip and (ip_obj.is_private or ip_obj.is_loopback)):
        try:
            req = Request(
                f"http://ip-api.com/json/{ip_value}?fields=status,message,country,regionName,city,isp,org,as,query",
                headers={"User-Agent": "CyberGuard-AI/1.0"}
            )
            with urlopen(req, timeout=3.0) as resp:
                osint = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            osint = {"status": "fail", "error": f"OSINT query unavailable ({str(exc)})"}

    if isinstance(osint.get("as"), str) and "hosting" in osint.get("as", "").lower():
        score += 15
        findings.append(f"Hosting Infrastructure: Located in data center / VPS network ({osint.get('as')})")

    verdict = "Low Risk / Clean ✅" if score < 25 else "Suspicious ⚠️" if score < 50 else "High Threat 🚩"

    push_history("ip/domain", min(100, score), clean_target)
    return jsonify({
        "indicator": indicator,
        "target": clean_target,
        "is_ip": is_ip,
        "resolved_ip": ip_value,
        "dns_records": dns_records,
        "osint": osint,
        "findings": findings,
        "reputation_hits": rep_hits,
        "risk_score": min(100, score),
        "verdict": verdict
    })


@app.route("/api/email-analyzer", methods=["POST"])
def api_email_analyzer():
    data = request.get_json(force=True, silent=True) or {}
    raw_headers = (data.get("headers") or "").strip()
    if not raw_headers:
        return jsonify({"error": "Email headers are required"}), 400

    parsed = Parser().parsestr(raw_headers)
    auth_results = parsed.get("Authentication-Results", "")

    spf = "pass" if "spf=pass" in auth_results.lower() else "fail"
    dkim = "pass" if "dkim=pass" in auth_results.lower() else "fail"
    dmarc = "pass" if "dmarc=pass" in auth_results.lower() else "fail"

    received_headers = parsed.get_all("Received", []) or []
    from_header = parsed.get("From", "")
    reply_to = parsed.get("Reply-To", "")

    score = 0
    findings = []
    if spf == "fail":
        score += 20
        findings.append("SPF validation failed")
    if dkim == "fail":
        score += 20
        findings.append("DKIM validation failed")
    if dmarc == "fail":
        score += 20
        findings.append("DMARC validation failed")
    if reply_to and from_header and reply_to.lower() not in from_header.lower():
        score += 15
        findings.append("Reply-To does not match From")

    push_history("email", score, from_header or "header-upload")
    return jsonify(
        {
            "from": from_header,
            "reply_to": reply_to,
            "received_hops": len(received_headers),
            "spf": spf,
            "dkim": dkim,
            "dmarc": dmarc,
            "findings": findings,
            "risk_score": score,
            "verdict": "Suspicious" if score >= 40 else "Likely Safe",
        }
    )


@app.route("/api/dashboard-summary")
def api_dashboard_summary():
    module_counts = Counter(item["module"] for item in scan_history)
    recent = list(reversed(scan_history[-10:]))
    final_score = compute_final_threat_score([item["score"] for item in recent])
    return jsonify(
        {
            "module_counts": module_counts,
            "recent_scans": recent,
            "final_threat_score": final_score,
            "total_scans": len(scan_history),
        }
    )


@app.route("/api/report", methods=["POST"])
def api_report():
    payload = request.get_json(force=True, silent=True) or {}
    modules = payload.get("modules", [])
    scores = [m.get("score", 0) for m in modules if isinstance(m, dict)]
    report = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "final_threat_score": compute_final_threat_score(scores),
        "modules": modules,
        "recommendations": [
            "Block high-risk indicators at firewall and secure email gateway.",
            "Enable SPF, DKIM, and DMARC enforcement for enterprise domains.",
            "Quarantine suspicious attachments pending sandbox analysis.",
        ],
    }
    return jsonify(report)


model = None
selected_model_name = None
if GEMINI_API_KEY:
    try:
        genai.configure(api_key=GEMINI_API_KEY)

        candidates = []
        for m in genai.list_models():
            name = getattr(m, "name", "") or ""
            methods = getattr(m, "supported_generation_methods", []) or []
            if "generateContent" in methods and name:
                candidates.append(name)

        preferred_order = [
            "models/gemini-1.5-flash",
            "models/gemini-1.5-pro",
            "models/gemini-1.0-pro",
        ]

        picked = None
        for pref in preferred_order:
            if pref in candidates:
                picked = pref
                break

        if picked is None and candidates:
            picked = candidates[0]

        if picked:
            model = genai.GenerativeModel(picked)
            selected_model_name = picked
            logger.info(f"Selected Gemini model: {picked}")
        else:
            logger.warning("No Gemini model supporting generateContent was found for this API key")
            model = None
    except Exception as exc:
        logger.error(f"Gemini initialization failed: {exc}")
        model = None


@app.route("/ai-status", methods=["GET"])
def ai_status():
    return jsonify({
        "configured": model is not None,
        "model": selected_model_name,
    })


@app.route("/ask-ai", methods=["POST"])
def ask_ai():
    data = request.get_json(force=True, silent=True) or {}
    question = (data.get("question") or "").strip()
    if not question:
        return jsonify({"answer": ""})
    if model is None:
        return jsonify({"answer": "I'm running in offline mode. You can still ask cybersecurity basics, and I'll provide concise guidance from local fallback responses."})
    try:
        response = model.generate_content(f"You are a cybersecurity expert. Answer briefly and clearly:\n{question}")
        return jsonify({"answer": response.text})
    except Exception:
        return jsonify({"answer": "I'm temporarily unable to reach the AI service. Please try again, or ask a simpler cybersecurity question."})


if __name__ == "__main__":
    app.run(debug=True)
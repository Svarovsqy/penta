import os
import re
import json
import time
import socket
import shutil
import logging
import hashlib
import argparse
import subprocess
import urllib.parse
from datetime import datetime
from pathlib import Path

import requests

try:
    from whois import whois as whois_func
except ImportError:
    whois_func = None

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.backends import default_backend
except ImportError:
    x509 = None

try:
    import favicon
except ImportError:
    favicon = None

class C:
    HEAD  = '\033[38;5;66m'
    SOFT  = '\033[38;5;246m'
    INFO  = '\033[38;5;152m'
    WARN  = '\033[38;5;196m'
    OK    = '\033[38;5;108m'
    BOLD  = '\033[1m'
    DIM   = '\033[2m'
    RESET = '\033[0m'

    GREEN   = OK
    YELLOW  = INFO
    RED     = WARN
    BLUE    = INFO
    CYAN    = HEAD
    MAGENTA = HEAD

HOME = Path.home()
DESKTOP = HOME / "Desktop"

CLOUDFAIL_DIR = HOME / "CloudFail"
NIKTO_DIR = HOME / "nikto-latest" / "program"
SECLISTS_WORDLIST = HOME / "SecLists" / "Discovery" / "Web-Content" / "common.txt"

PROFILES = {
    "deep": {
        "nmap_aggression": "-T4 -p- -sV -sC -Pn --script=http-enum,http-title,http-methods,http-headers,ssl-enum-ciphers,vuln",
        "timeout": 7200
    }
}


class CleanLogFilter(logging.Filter):
    def filter(self, record):
        msg = record.getMessage()

        m = re.search(r'^Nmap → sudo nmap .+ (\S+)\s*$', msg)
        if m:
            record.msg = f"Nmap → {m.group(1)}"
            record.args = None
            return True

        m = re.search(r'^Nikto → .+nikto\.pl -h (\S+)', msg)
        if m:
            record.msg = f"Nikto → {m.group(1)}"
            record.args = None
            return True

        m = re.search(r'^CloudFail → .+cloudfail\.py -t (\S+)\s*$', msg)
        if m:
            record.msg = f"CloudFail → {m.group(1)}"
            record.args = None
            return True

        m = re.search(r'^(ffuf:\d+) → ffuf -u (\S+)', msg)
        if m:
            record.msg = f"{m.group(1)} → {m.group(2)}"
            record.args = None
            return True

        if msg.startswith("Output: "):
            return False

        return True


def setup_logging(log_file: Path):

    logger = logging.getLogger("penta")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    fmt = logging.Formatter('[%(asctime)s] %(levelname)s: %(message)s', '%H:%M:%S')
    clean_filter = CleanLogFilter()

    sh = logging.StreamHandler()
    sh.setFormatter(fmt)
    sh.addFilter(clean_filter)
    logger.addHandler(sh)

    fh = logging.FileHandler(log_file, encoding='utf-8')
    fh.setFormatter(fmt)
    logger.addHandler(fh)

    return logger


def log_section(logger, name):
    logger.info(f"=== {name} ===")


def print_banner():
    width = shutil.get_terminal_size((120, 30)).columns
    title = [
        "50 45 4E 54 41"
    ]
    services = "nmap  ·  whois  ·  nikto  ·  ffuf  ·  cloudfail  ·  tls  ·  favicon  ·  dns"
    line = "─" * min(width - 4, 120)

    print()
    print(C.HEAD + line.center(width) + C.RESET)
    print()
    for row in title:
        print(C.HEAD + row.center(width) + C.RESET)
    print()
    print(C.SOFT + " ".center(width) + C.RESET)
    print(C.INFO + services.center(width) + C.RESET)
    print(C.HEAD + line.center(width) + C.RESET)
    print()

def print_warning():
    print(C.WARN + " " + C.RESET)
    print(C.SOFT + " " + C.RESET)
    print()

def safe_domain(domain: str) -> bool:
    return bool(re.match(r'^[a-zA-Z0-9.\-]+$', domain))


def run_tool(logger, name, cmd_list, cwd=None, timeout=3600, outfile=None):
    logger.info(f"{name} → {' '.join(str(c) for c in cmd_list)}")
    start = time.time()

    cmd_str_list = [str(c) for c in cmd_list]

    if outfile:
        try:
            with open(outfile, "w", encoding="utf-8", errors="replace") as fout:
                p = subprocess.run(
                    cmd_str_list,
                    cwd=str(cwd) if cwd else None,
                    stdout=fout,
                    stderr=subprocess.STDOUT,
                    timeout=timeout,
                )
            elapsed = time.time() - start
            if p.returncode != 0:
                logger.warning(f"{name} → код возврата {p.returncode} ({elapsed:.1f} сек)")
            else:
                logger.info(f"{name} → готово ({elapsed:.1f} сек)")

            try:
                with open(outfile, "r", encoding="utf-8", errors="replace") as f:
                    output = f.read()
            except Exception:
                output = ""
            return output, p.returncode

        except subprocess.TimeoutExpired:
            logger.error(f"{name} → таймаут после {timeout} сек")
            return f"Timeout after {timeout}s", 124
        except FileNotFoundError as e:
            logger.error(f"{name} → инструмент не найден: {e}")
            return f"Tool not found: {e}", 127
        except Exception as e:
            logger.error(f"{name} → исключение: {e}")
            return f"Exception: {e}", 1

    try:
        p = subprocess.run(
            cmd_str_list,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace",
        )
        output = (p.stdout or "").strip() + "\n\n[STDERR]\n" + (p.stderr or "").strip()
        elapsed = time.time() - start
        if p.returncode != 0:
            logger.warning(f"{name} → код возврата {p.returncode} ({elapsed:.1f} сек)")
        else:
            logger.info(f"{name} → готово ({elapsed:.1f} сек)")
        return output, p.returncode
    except subprocess.TimeoutExpired:
        logger.error(f"{name} → таймаут после {timeout} сек")
        return f"Timeout after {timeout}s", 124
    except FileNotFoundError as e:
        logger.error(f"{name} → инструмент не найден: {e}")
        return f"Tool not found: {e}", 127
    except Exception as e:
        logger.error(f"{name} → исключение: {e}")
        return f"Exception: {e}", 1

def parse_nmap_ports(nmap_output: str):
    ports = []
    for line in nmap_output.splitlines():
        m = re.search(r"(\d+)/tcp\s+open\s+(\S+)\s*(.*)?", line)
        if m:
            ports.append({
                "port": int(m.group(1)),
                "service": m.group(2),
                "version": (m.group(3) or "").strip()
            })
    return ports

def detect_dns_provider(nameservers):
    if not nameservers:
        return "Unknown"
    ns = " ".join(str(n) for n in nameservers).lower()
    providers = {
        "cloudflare": "Cloudflare",
        "awsdns": "AWS Route53",
        "digitalocean": "DigitalOcean",
        "google": "Google DNS",
        "ddos-guard": "DDoS-Guard",
        "namecheap": "Namecheap",
        "godaddy": "GoDaddy",
    }
    for key, val in providers.items():
        if key in ns:
            return val
    return "Other / Unknown"


def detect_technologies(headers):
    tech = []
    server = headers.get("Server", "").lower()
    powered = headers.get("X-Powered-By", "").lower()
    if "nginx" in server:
        tech.append("nginx")
    if "apache" in server:
        tech.append("Apache")
    if "cloudflare" in server:
        tech.append("Cloudflare")
    if "php" in powered:
        tech.append("PHP")
    if "express" in powered:
        tech.append("Express.js")
    return tech


def choose_ffuf_ports(ports):
    web = []
    for p in ports:
        if p["port"] in [80, 443, 8080, 8443] or "http" in p["service"].lower():
            web.append(p["port"])
    return list(set(web))


def extract_cloudfail_summary(path: Path):
    if not path.exists():
        return []
    with open(path, encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()
    summary = []
    start = False
    for line in lines:
        if "Scan Summary" in line:
            start = True
            continue
        if start and line.strip():
            summary.append(line.strip())
        if start and not line.strip():
            break
    return summary

def get_historical_dns(domain):
    sources = [
        f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
        f"https://api.hackertarget.com/hostsearch/?q={domain}",
    ]
    ips = set()
    for url in sources:
        try:
            r = requests.get(url, timeout=10)
            if r.status_code == 200:
                ips.update(re.findall(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', r.text))
        except Exception:
            pass
    return sorted(ips)


def get_tls_fingerprint(ip, domain, port=443):
    if not x509:
        return "cryptography library not installed"
    try:
        out = subprocess.check_output(
            ["openssl", "s_client",
             "-connect", f"{ip}:{port}",
             "-servername", domain,
             "-showcerts"],
            input=b"Q\n",
            stderr=subprocess.DEVNULL,
            timeout=15
        )
        text = out.decode("utf-8", errors="ignore")
        m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                      text, re.DOTALL)
        if not m:
            return "No certificate found"
        cert = x509.load_pem_x509_certificate(m.group(0).encode(), default_backend())
        der = cert.public_bytes(serialization.Encoding.DER)
        return hashlib.sha256(der).hexdigest()
    except Exception as e:
        return f"Error: {e}"


def get_favicon_hash(url):
    if not favicon:
        return "favicon library not installed"
    try:
        icons = favicon.get(url, timeout=10)
        if icons:
            r = requests.get(icons[0].url, timeout=10)
            return hashlib.md5(r.content).hexdigest()
        return "No favicon"
    except Exception as e:
        return f"Error: {e}"


def analyze_headers(url):
    try:
        r = requests.get(url, timeout=8, headers={"User-Agent": "Mozilla/5.0"}, allow_redirects=True)
        return {h: r.headers[h] for h in ["Server", "X-Powered-By", "Content-Type"] if h in r.headers}
    except Exception:
        return {}


def check_security_headers(url):
    checks = ["Content-Security-Policy", "X-Frame-Options",
              "Strict-Transport-Security", "X-Content-Type-Options",
              "Referrer-Policy", "Permissions-Policy"]
    try:
        r = requests.get(url, timeout=8, headers={"User-Agent": "Mozilla/5.0"}, allow_redirects=True)
        return {h: ("present" if h in r.headers else "missing") for h in checks}
    except Exception:
        return {}


def check_sensitive_files(url):
    files = [".env", ".git/HEAD", "backup.zip", "config.php", ".DS_Store",
             ".git/config", "wp-config.php", ".htaccess", "robots.txt", "sitemap.xml"]
    results = []

    fallback_size = None
    try:
        r = requests.get(
            f"{url}/__nonexistent_{int(time.time())}_xyz123__",
            timeout=5, headers={"User-Agent": "Mozilla/5.0"}
        )
        if r.status_code == 200:
            fallback_size = len(r.content)
    except Exception:
        pass

    for f in files:
        try:
            r = requests.get(f"{url}/{f}", timeout=5, headers={"User-Agent": "Mozilla/5.0"})
            size = len(r.content)
            status = r.status_code

            if fallback_size is not None and status == 200 and size == fallback_size:
                results.append(f"{f} → HTTP {status} ({size} bytes) — SPA fallback (NOT real file)")
            elif status == 200:
                results.append(f"{f} → ⚠️ HTTP {status} ({size} bytes) — POSSIBLY EXPOSED")
            elif status in (301, 302, 307, 308):
                results.append(f"{f} → HTTP {status} (redirect)")
            elif status in (401, 403):
                results.append(f"{f} → HTTP {status} (blocked but exists)")
            else:
                results.append(f"{f} → HTTP {status} ({size} bytes)")
        except Exception:
            results.append(f"{f} → connection error")
    return results

def run_nmap(logger, ip, logs_dir):
    nmap_cmd = ["sudo", "nmap"] + PROFILES["deep"]["nmap_aggression"].split() + [ip]
    out, _ = run_tool(logger, "Nmap", nmap_cmd,
                      timeout=PROFILES["deep"]["timeout"],
                      outfile=logs_dir / "nmap.txt")
    return parse_nmap_ports(out)

def format_whois_date(value):
    if value is None:
        return "N/A"
    if isinstance(value, list):
        value = value[0] if value else None
    if value is None:
        return "N/A"
    if hasattr(value, 'strftime'):
        return value.strftime("%Y-%m-%d")
    return str(value)

def run_whois(logger, domain, logs_dir):
    if not whois_func:
        logger.error("python-whois не установлен")
        return f"Error: python-whois not installed"
    try:
        w = whois_func(domain)
        with open(logs_dir / "whois.txt", "w", encoding="utf-8") as f:
            f.write(str(w))
        return {
            "Domain": domain,
            "Registrar": w.get("registrar", "N/A"),
            "Creation": format_whois_date(w.get("creation_date")),
            "Expiration": format_whois_date(w.get("expiration_date")),
            "Nameservers": w.get("name_servers", []) or [],
            "DNS Provider": detect_dns_provider(w.get("name_servers", []) or []),
        }
    except Exception as e:
        logger.error(f"WHOIS failed: {e}")
        return f"Error: {e}"


def run_cloudfail(logger, domain, logs_dir):
    if not safe_domain(domain):
        return ["Skipped: invalid domain characters"]
    if not CLOUDFAIL_DIR.exists():
        return ["Skipped: CloudFail not installed at " + str(CLOUDFAIL_DIR)]

    if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', domain):
        return ["Skipped: CloudFail работает только с доменами, цель — IP"]

    cf_python = CLOUDFAIL_DIR / "venv" / "bin" / "python"
    cf_script = CLOUDFAIL_DIR / "cloudfail.py"
    if not cf_python.exists():
        return ["Skipped: CloudFail venv not found at " + str(cf_python)]
    if not cf_script.exists():
        return ["Skipped: cloudfail.py not found at " + str(cf_script)]

    logger.info("CloudFail → обновление баз Cloudflare ASN")
    try:
        subprocess.run(
            [str(cf_python), str(cf_script), "-u"],
            cwd=str(CLOUDFAIL_DIR),
            capture_output=True,
            timeout=60
        )
    except Exception as e:
        logger.warning(f"CloudFail update failed (не критично): {e}")

    cf_log = logs_dir / "cloudfail.txt"
    cf_cmd = [str(cf_python), str(cf_script), "-t", domain]

    output, rc = run_tool(
        logger, "CloudFail", cf_cmd,
        cwd=CLOUDFAIL_DIR,
        timeout=1800,
        outfile=cf_log
    )

    findings = []
    if output:
        for line in output.splitlines():
            line = line.strip()
            if not line or line == "[STDERR]":
                continue
            if re.match(r'^[\s_/\\|`]+$', line):
                continue

            if "by m0rtem" in line or re.match(r'^v\d+\.\d+', line):
                continue

            if re.match(r'^\[\d{2}:\d{2}:\d{2}\]', line):
                findings.append(line)

            elif any(line.startswith(m) for m in ("[*]", "[+]", "[!]", "[-]")):
                findings.append(line)

    if not findings:
        if rc == 0:
            findings = ["CloudFail отработал, но интересных строк в выводе нет"]
        else:
            findings = [f"CloudFail вышел с кодом {rc} — см. Logs/cloudfail.txt"]

    return findings


def run_nikto(logger, url, logs_dir):
    nikto_pl = NIKTO_DIR / "nikto.pl"
    if not nikto_pl.exists():
        return ["Skipped: Nikto not installed at " + str(NIKTO_DIR)]

    nikto_log = logs_dir / "nikto.txt"

    bash_cmd = (
        f"set -o pipefail; "
        f"cd {NIKTO_DIR} && "
        f"./nikto.pl -h {url} -Tuning x -evasion 1 "
        f"-nointeractive -Pause 2 -maxtime 1800 2>&1 | tee {nikto_log}"
    )

    logger.info(f"Nikto → {bash_cmd}")
    start = time.time()

    try:
        with open(os.devnull, "rb") as stdin_null:
            p = subprocess.run(
                ["bash", "-c", bash_cmd],
                stdin=stdin_null,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3600,
            )
        elapsed = time.time() - start
        rc = p.returncode

        if rc != 0:
            logger.warning(f"Nikto → код возврата {rc} ({elapsed:.1f} сек)")
        else:
            logger.info(f"Nikto → готово ({elapsed:.1f} сек)")

    except subprocess.TimeoutExpired:
        logger.error("Nikto → таймаут после 3600 сек")
        return ["Timeout after 3600s"]
    except Exception as e:
        logger.error(f"Nikto → исключение: {e}")
        return [f"Exception: {e}"]

    return parse_nikto_findings(nikto_log)


def parse_nikto_findings(nikto_log):
    if not nikto_log.exists():
        return ["Nikto log not found"]

    try:
        with open(nikto_log, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except Exception as e:
        return [f"Cannot read nikto.txt: {e}"]

    if len(content) < 200:
        return [f"Nikto log too short ({len(content)} bytes) — scan likely failed early"]

    target_info = []
    ssl_lines = []
    server_line = ""
    vulnerabilities = []
    summary_line = ""
    in_ssl_block = False

    for line in content.splitlines():
        line = line.rstrip()
        stripped = line.strip()

        if stripped.startswith("+ Target IP:"):
            target_info.append(stripped[2:].strip())
            in_ssl_block = False
        elif stripped.startswith("+ Target Hostname:"):
            target_info.append(stripped[2:].strip())
            in_ssl_block = False
        elif stripped.startswith("+ Target Port:"):
            target_info.append(stripped[2:].strip())
            in_ssl_block = False
        elif stripped.startswith("+ SSL Info:"):
            in_ssl_block = True
            ssl_lines.append(stripped[2:].strip())
        elif in_ssl_block and (line.startswith("                      ") or line.startswith("\t")):
            ssl_lines.append(stripped)
        elif stripped.startswith("+ Server:"):
            in_ssl_block = False
            server_line = stripped[2:].strip()
        elif re.match(r"\+ \[\d+\]", stripped):
            in_ssl_block = False
            vulnerabilities.append(stripped[2:].strip())
        elif "requests:" in stripped and "items reported" in stripped:
            in_ssl_block = False
            summary_line = stripped[2:].strip() if stripped.startswith("+ ") else stripped
        else:
            in_ssl_block = False

    result = []
    result.extend(target_info)
    if server_line:
        result.append(server_line)
    if ssl_lines:
        result.append(" | ".join(ssl_lines))
    if summary_line:
        result.append(summary_line)
    if vulnerabilities:
        result.append(f"--- Findings ({len(vulnerabilities)}) ---")
        result.extend(vulnerabilities)

    if not result:
        return ["Nikto отработал, но findings не извлечены — см. Logs/nikto.txt"]
    return result


def count_wordlist_lines(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return sum(1 for line in f if line.strip() and not line.startswith("#"))
    except Exception:
        return 0


def run_ffuf_with_progress(logger, port, ffuf_cmd, out_json, total_words, expected_minutes):
    import threading
    import signal

    bar_width = 40
    start_t = time.time()
    expected_sec = expected_minutes * 60
    stop_flag = {"stop": False}

    def draw_progress():
        while not stop_flag["stop"]:
            elapsed = time.time() - start_t
            pct = min(99, int(elapsed / expected_sec * 100))
            filled = int(bar_width * pct / 100)
            bar = "#" * filled + "-" * (bar_width - filled)
            elapsed_min = int(elapsed // 60)
            elapsed_sec = int(elapsed % 60)
            line = f"  ffuf:{port} [{bar}] {pct:>3}%  elapsed {elapsed_min}m{elapsed_sec:02d}s"
            print(f"\r{line}", end="", flush=True)
            time.sleep(2)

    progress_thread = threading.Thread(target=draw_progress, daemon=True)
    progress_thread.start()

    rc = 1
    proc = None

    try:
        with open(os.devnull, "rb") as stdin_null:

            proc = subprocess.Popen(
                [str(c) for c in ffuf_cmd],
                stdin=stdin_null,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            try:
                rc = proc.wait(timeout=expected_sec + 30)
            except subprocess.TimeoutExpired:
                logger.info(f"ffuf:{port} время истекло, посылаю SIGTERM (даём сохранить результаты)...")
                proc.send_signal(signal.SIGTERM)
                try:
                    rc = proc.wait(timeout=60)
                except subprocess.TimeoutExpired:
                    logger.warning(f"ffuf:{port} не реагирует на SIGTERM, шлю SIGKILL")
                    proc.kill()
                    rc = proc.wait(timeout=10)
                    rc = 137
    except Exception as e:
        logger.error(f"ffuf:{port} exception: {e}")
        rc = 1
        if proc is not None:
            try:
                proc.kill()
            except Exception:
                pass

    stop_flag["stop"] = True
    progress_thread.join(timeout=3)

    elapsed = time.time() - start_t
    elapsed_min = int(elapsed // 60)
    elapsed_sec = int(elapsed % 60)
    final_pct = 100 if rc == 0 else int(min(99, elapsed / expected_sec * 100))
    bar = ("#" * bar_width) if rc == 0 else (
        "#" * int(bar_width * final_pct / 100) +
        "-" * (bar_width - int(bar_width * final_pct / 100))
    )
    status = "OK" if rc == 0 else f"rc={rc}"
    print(f"\r  ffuf:{port} [{bar}] {final_pct:>3}%  done in {elapsed_min}m{elapsed_sec:02d}s  [{status}]")

    return rc, elapsed


def run_ffuf(logger, domain, ports, logs_dir, mode="short"):
    if not SECLISTS_WORDLIST.exists():
        return {"error": f"Wordlist not found: {SECLISTS_WORDLIST}"}

    ffuf_ports = choose_ffuf_ports(ports)
    parsed = {}
    total_words = count_wordlist_lines(SECLISTS_WORDLIST)

    for idx, port in enumerate(ffuf_ports):
        if idx > 0:
            time.sleep(30)

        scheme = "https" if port in [443, 8443] else "http"
        target = f"{scheme}://{domain}:{port}/FUZZ"
        out_json = logs_dir / f"ffuf_{port}.json"

        if mode == "full":
            ffuf_cmd = [
                "ffuf",
                "-u", target,
                "-w", str(SECLISTS_WORDLIST),
                "-mc", "200,301,302,307,308,403",
                "-ac",
                "-t", "1",
                "-rate", "1",
                "-p", "3-5",
                "-timeout", "10",
                "-maxtime", "3600",
                "-r",
                "-H", "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
                "-H", "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "-of", "json",
                "-o", str(out_json),
            ]

            expected_minutes = 60
            logger.info(f"ffuf:{port} ПОЛНЫЙ режим, лимит ~{expected_minutes} минут на порт")
            print(f"\n  Запускаю ffuf на порт {port} (полный режим, ~{expected_minutes} минут)")

            rc, elapsed = run_ffuf_with_progress(
                logger, port, ffuf_cmd, out_json, total_words, expected_minutes
            )
            if rc == 0:
                logger.info(f"ffuf:{port} → готово ({elapsed:.1f} сек)")
            else:
                logger.warning(f"ffuf:{port} → код возврата {rc} ({elapsed:.1f} сек)")

        else:
            ffuf_cmd = [
                "ffuf",
                "-u", target,
                "-w", str(SECLISTS_WORDLIST),
                "-mc", "200,301,302,307,308,403",
                "-ac",
                "-t", "2",
                "-rate", "2",
                "-timeout", "8",
                "-maxtime", "600",
                "-p", "0.3-0.7",
                "-r",
                "-H", "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
                "-H", "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "-of", "json",
                "-o", str(out_json),
            ]
            run_tool(logger, f"ffuf:{port}", ffuf_cmd, timeout=700)

        try:
            if not out_json.exists():
                parsed[port] = "ffuf finished but no JSON saved (likely all requests timed out)"
                continue
            with open(out_json, encoding="utf-8") as f:
                data = json.load(f)
            results = data.get("results", []) or []
            good = [r for r in results if r.get("status") in [200, 301, 302, 307, 308, 403]]
            if good:
                parsed[port] = good
            else:
                parsed[port] = f"ffuf finished — 0 results matched filters (checked {len(results)} responses)"
        except Exception as e:
            parsed[port] = f"parse error: {e}"

    return parsed

def generate_markdown_report(report: dict, output_file: Path):
    sections = report["sections"]

    ports = sections.get("Open Ports", []) or []
    ffuf = sections.get("FFUF Results", {}) or {}
    ffuf_count = sum(len(v) for v in ffuf.values() if isinstance(v, list))
    sensitive = sections.get("Sensitive Files", []) or []
    sensitive_found = sum(
        1 for s in sensitive
        if "POSSIBLY EXPOSED" in s
    )
    historical = sections.get("Historical DNS", []) or []
    sec_headers = sections.get("Security Headers", {}) or {}
    missing_headers = sum(1 for v in sec_headers.values() if v == "missing")

    with open(output_file, "w", encoding="utf-8") as f:
        f.write("Penta отчет\n")
        f.write("=" * 60 + "\n\n")
        f.write(f"Цель:         {report['target']}\n")
        f.write(f"Домен:        {report['domain']}\n")
        f.write(f"IP:           {report['ip']}\n")
        f.write(f"Дата:         {report['datetime']}\n")
        f.write(f"Длительность: {report['duration']}\n")
        f.write("\n")

        f.write("NMAP\n")
        f.write("-" * 60 + "\n")
        f.write(f"  IP:     {report['ip']}\n")
        f.write(f"  Status: up\n\n")
        f.write("  Open Ports\n")
        if ports:
            for p in ports:
                f.write(f"    - {p}\n")
        else:
            f.write("    Открытых портов не обнаружено\n")
        f.write("\n")

        f.write("WHOIS\n")
        f.write("-" * 60 + "\n")
        whois_data = sections.get("WHOIS")
        if isinstance(whois_data, dict):
            for k, v in whois_data.items():
                if isinstance(v, list) and v:
                    f.write(f"  {k}: {', '.join(str(x) for x in v)}\n")
                else:
                    f.write(f"  {k}: {v}\n")
        else:
            f.write(f"  {whois_data}\n")
        f.write("\n")

        f.write("WEB SERVER\n")
        f.write("-" * 60 + "\n")
        ws = sections.get("Web Server", {}) or {}
        if ws:
            for k, v in ws.items():
                f.write(f"  {k}: {v}\n")
        else:
            f.write("  Заголовки не получены\n")

        techs = sections.get("Technologies", []) or []
        if techs:
            f.write(f"  Technologies: {', '.join(techs)}\n")
        f.write("\n")

        f.write("SECURITY HEADERS\n")
        f.write("-" * 60 + "\n")
        if sec_headers:
            for h, status in sec_headers.items():
                marker = "[present]" if status == "present" else "[MISSING]"
                f.write(f"  {marker:<11} {h}\n")
        else:
            f.write("  Не удалось проверить\n")
        f.write("\n")

        f.write("SENSITIVE FILES\n")
        f.write("-" * 60 + "\n")
        if sensitive:
            for s in sensitive:
                f.write(f"  - {s}\n")
        else:
            f.write("  Не проверялись\n")
        f.write("\n")

        f.write("TLS / FAVICON\n")
        f.write("-" * 60 + "\n")
        f.write(f"  TLS Fingerprint (SHA256): {sections.get('TLS Fingerprint', 'N/A')}\n")
        f.write(f"  Favicon Hash (MD5):       {sections.get('Favicon Hash', 'N/A')}\n")
        f.write("\n")

        f.write("HISTORICAL DNS\n")
        f.write("-" * 60 + "\n")
        if historical:
            for ip in historical:
                f.write(f"  - {ip}\n")
        else:
            f.write("  Исторических IP не найдено\n")
        f.write("\n")

        f.write("CLOUDFAIL\n")
        f.write("-" * 60 + "\n")
        cf = sections.get("CloudFail Summary", []) or []
        if cf:
            for line in cf:
                f.write(f"  {line}\n")
        else:
            f.write("  CloudFail данных нет\n")
        f.write("\n")

        f.write("NIKTO\n")
        f.write("-" * 60 + "\n")
        nikto_data = sections.get("Nikto", "N/A")
        if isinstance(nikto_data, list):
            if not nikto_data:
                f.write("  Nikto findings отсутствуют\n")
            else:
                for line in nikto_data:
                    if line.startswith("---"):
                        clean = line.strip("- ")
                        f.write(f"\n  {clean}\n")
                    else:
                        f.write(f"  {line}\n")
        else:
            f.write(f"  {nikto_data}\n")
        f.write("\n")

        f.write("FFUF — найденные пути\n")
        f.write("-" * 60 + "\n")
        if ffuf:
            for port, results in ffuf.items():
                f.write(f"\n  Порт {port}:\n")
                if isinstance(results, list) and results:
                    for r in results[:50]:
                        url = r.get("url", "")
                        status = r.get("status", "")
                        length = r.get("length", "")
                        f.write(f"    - {url} -> HTTP {status} ({length} bytes)\n")
                    if len(results) > 50:
                        f.write(f"    ...и ещё {len(results) - 50}, см. JSON в Logs/\n")
                elif isinstance(results, list):
                    f.write("    Ничего не найдено\n")
                else:
                    f.write(f"    {results}\n")
        else:
            f.write("  Веб-портов для фуззинга не обнаружено\n")
        f.write("\n")

        f.write("ИТОГОВАЯ СВОДКА\n")
        f.write("-" * 60 + "\n")
        f.write(f"  Открытых портов:                {len(ports)}\n")
        f.write(f"  Найдено путей через ffuf:       {ffuf_count}\n")
        f.write(f"  Доступных чувствительных файлов: {sensitive_found}\n")
        f.write(f"  Отсутствующих security headers: {missing_headers} из {len(sec_headers)}\n")
        f.write(f"  Исторических IP:                {len(historical)}\n")
        f.write(f"  CloudFail записей:              {len(cf)}\n")
        f.write("\n")
        f.write("-" * 60 + "\n")
        f.write("Все сырые логи находятся в папке Logs/ рядом с этим отчётом.\n")
        f.write("JSON-версия отчёта: report.json\n")

def _html_escape(text):
    if text is None:
        return ""
    s = str(text)
    return (s.replace("&", "&amp;")
             .replace("<", "&lt;")
             .replace(">", "&gt;")
             .replace('"', "&quot;"))


def generate_html_report(report: dict, output_file: Path):

    sections = report["sections"]

    ports = sections.get("Open Ports", []) or []
    ffuf = sections.get("FFUF Results", {}) or {}
    ffuf_count = sum(len(v) for v in ffuf.values() if isinstance(v, list))
    sensitive = sections.get("Sensitive Files", []) or []
    sensitive_found = sum(1 for s in sensitive if "POSSIBLY EXPOSED" in s)
    historical = sections.get("Historical DNS", []) or []
    sec_headers = sections.get("Security Headers", {}) or {}
    missing_headers = sum(1 for v in sec_headers.values() if v == "missing")
    total_headers = len(sec_headers)
    cf = sections.get("CloudFail Summary", []) or []
    cf_count = len(cf) if isinstance(cf, list) else 0
    nikto_data = sections.get("Nikto", []) or []
    nikto_findings_count = (
        sum(1 for ln in nikto_data if isinstance(ln, str) and re.match(r"^\[\d+\]", ln))
        if isinstance(nikto_data, list) else 0
    )
    web_server = sections.get("Web Server", {}) or {}
    techs = sections.get("Technologies", []) or []

    css = """
    :root {
      --bg: #2B3034;
      --panel: #353B40;
      --head: #627C8C;
      --soft: #989398;
      --light: #B9C7D2;
      --accent: #E93C35;
      --ok: #6FA47A;
      --border: rgba(185,199,210,0.08);
    }
    * { box-sizing: border-box; }
    body {
      background: var(--bg);
      color: var(--light);
      font-family: 'Segoe UI', 'Helvetica Neue', Arial, sans-serif;
      margin: 0; padding: 24px; line-height: 1.5; font-size: 14px;
    }
    .container { max-width: 1100px; margin: 0 auto; }
    header.title {
      background: var(--panel);
      border-radius: 6px;
      padding: 24px 28px;
      margin-bottom: 18px;
    }
    header.title h1 {
      margin: 0 0 4px 0;
      color: var(--head);
      font-size: 22px;
      font-weight: 600;
      letter-spacing: 0.5px;
    }
    header.title .sub {
      color: var(--soft);
      font-size: 12px;
      margin-bottom: 18px;
    }
    .meta {
      display: grid;
      grid-template-columns: max-content 1fr max-content 1fr;
      gap: 8px 24px;
      font-size: 13px;
    }
    .meta .k { color: var(--soft); }
    .meta .v { color: var(--light); font-weight: 500; }
    .cards {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 12px;
      margin-bottom: 18px;
    }
    .card {
      background: var(--panel);
      border-radius: 6px;
      padding: 16px 18px;
    }
    .card .label { color: var(--soft); font-size: 12px; margin-bottom: 8px; }
    .card .value { color: var(--light); font-size: 28px; font-weight: 600; }
    .card .value.danger { color: var(--accent); }
    .card .value.ok { color: var(--ok); }
    section.block {
      background: var(--panel);
      border-radius: 6px;
      margin-bottom: 14px;
      overflow: hidden;
    }
    section.block .head {
      padding: 12px 18px;
      display: flex; align-items: center; justify-content: space-between;
      border-bottom: 1px solid var(--border);
    }
    section.block .head .num {
      color: var(--soft); font-size: 12px; margin-right: 10px;
      font-variant-numeric: tabular-nums;
    }
    section.block .head .name {
      color: var(--head); font-size: 14px; font-weight: 600;
      text-transform: uppercase; letter-spacing: 0.5px;
    }
    section.block .head .pill {
      background: rgba(98,124,140,0.18);
      color: var(--head);
      padding: 3px 10px; border-radius: 12px;
      font-size: 11px; font-weight: 600;
    }
    section.block .head .pill.danger {
      background: rgba(233,60,53,0.15);
      color: var(--accent);
    }
    section.block .body { padding: 14px 18px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    table td { padding: 7px 8px; border-bottom: 1px solid var(--border); }
    table td:first-child { color: var(--head); font-weight: 600; width: 200px; }
    table tr:last-child td { border-bottom: none; }
    .port-row {
      display: grid;
      grid-template-columns: 100px 80px 120px 1fr;
      gap: 14px;
      padding: 6px 0;
      border-bottom: 1px solid var(--border);
      font-size: 13px;
    }
    .port-row:last-child { border-bottom: none; }
    .port-row .port { color: var(--head); font-weight: 600; font-family: monospace; }
    .port-row .state { color: var(--ok); }
    .port-row .service { color: var(--light); font-family: monospace; }
    .port-row .version { color: var(--soft); }
    .header-row {
      display: grid;
      grid-template-columns: 100px 1fr;
      gap: 14px;
      padding: 6px 0;
      border-bottom: 1px solid var(--border);
    }
    .header-row:last-child { border-bottom: none; }
    .header-row .status { font-weight: 600; }
    .header-row .status.present { color: var(--ok); }
    .header-row .status.missing { color: var(--accent); }
    .header-row .name { color: var(--light); }
    .list-item {
      padding: 5px 0;
      border-bottom: 1px solid var(--border);
      font-size: 13px;
      color: var(--light);
    }
    .list-item:last-child { border-bottom: none; }
    .list-item .danger { color: var(--accent); font-weight: 600; }
    .list-item .ok { color: var(--ok); }
    .list-item .soft { color: var(--soft); }
    code, .mono {
      font-family: 'JetBrains Mono', 'Consolas', 'Courier New', monospace;
      background: rgba(185,199,210,0.06);
      color: var(--light);
      padding: 2px 6px; border-radius: 3px;
      font-size: 12px;
      word-break: break-all;
    }
    .findings-header {
      color: var(--head);
      font-weight: 600;
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      margin: 14px 0 8px 0;
      padding-bottom: 6px;
      border-bottom: 1px solid var(--border);
    }
    footer {
      color: var(--soft); font-size: 12px;
      text-align: center;
      padding: 18px;
      margin-top: 10px;
    }
    """

    with open(output_file, "w", encoding="utf-8") as f:
        f.write("<!DOCTYPE html>\n<html lang='ru'>\n<head>\n")
        f.write("<meta charset='utf-8'>\n")
        f.write("<title>Penta отчёт</title>\n")
        f.write(f"<style>{css}</style>\n")
        f.write("</head>\n<body>\n<div class='container'>\n")

        f.write("<header class='title'>\n")
        f.write("  <h1>Penta — отчёт по сканированию</h1>\n")
        f.write(f"  <div class='sub'>Educational reconnaissance · профиль deep</div>\n")
        f.write("  <div class='meta'>\n")
        f.write(f"    <div class='k'>Цель:</div><div class='v'>{_html_escape(report['target'])}</div>\n")
        f.write(f"    <div class='k'>IP:</div><div class='v'>{_html_escape(report['ip'])}</div>\n")
        f.write(f"    <div class='k'>Домен:</div><div class='v'>{_html_escape(report['domain'])}</div>\n")
        f.write(f"    <div class='k'>Дата:</div><div class='v'>{_html_escape(report['datetime'])}</div>\n")
        f.write(f"    <div class='k'>Длительность:</div><div class='v'>{_html_escape(report['duration'])}</div>\n")
        f.write(f"    <div class='k'>Профиль:</div><div class='v'>deep</div>\n")
        f.write("  </div>\n")
        f.write("</header>\n")

        f.write("<div class='cards'>\n")
        cards = [
            ("Открытых портов", len(ports), None),
            ("Найдено путей (ffuf)", ffuf_count, None),
            ("Чувств. файлов (200)", sensitive_found, "danger" if sensitive_found > 0 else None),
            ("Security headers отсутствует", f"{missing_headers} / {total_headers}", "danger" if missing_headers > 0 else None),
            ("Исторических IP", len(historical), None),
            ("CloudFail записей", cf_count, None),
        ]
        for label, value, cls in cards:
            cls_attr = f" {cls}" if cls else ""
            f.write("  <div class='card'>\n")
            f.write(f"    <div class='label'>{_html_escape(label)}</div>\n")
            f.write(f"    <div class='value{cls_attr}'>{_html_escape(value)}</div>\n")
            f.write("  </div>\n")
        f.write("</div>\n")

        f.write("<section class='block'>\n")
        f.write(f"  <div class='head'><div><span class='num'>01</span><span class='name'>Открытые порты — nmap</span></div>")
        f.write(f"<span class='pill'>{len(ports)} портов</span></div>\n")
        f.write("  <div class='body'>\n")
        if ports:
            for p in ports:
                m = re.match(r"(\d+)/tcp\s*-\s*(\S+)(?:\s*\((.+)\))?", str(p))
                if m:
                    port_label = f"{m.group(1)}/tcp"
                    service = m.group(2)
                    version = m.group(3) or ""
                else:
                    port_label, service, version = str(p), "", ""
                f.write("    <div class='port-row'>")
                f.write(f"<div class='port'>{_html_escape(port_label)}</div>")
                f.write(f"<div class='state'>open</div>")
                f.write(f"<div class='service'>{_html_escape(service)}</div>")
                f.write(f"<div class='version'>{_html_escape(version)}</div>")
                f.write("</div>\n")
        else:
            f.write("    <div class='list-item soft'>Открытых портов не обнаружено</div>\n")
        f.write("  </div></section>\n")

        f.write("<section class='block'>\n")
        whois_data = sections.get("WHOIS")
        pill_text = "данные получены" if isinstance(whois_data, dict) else "ошибка"
        pill_cls = "" if isinstance(whois_data, dict) else " danger"
        f.write(f"  <div class='head'><div><span class='num'>02</span><span class='name'>WHOIS</span></div>")
        f.write(f"<span class='pill{pill_cls}'>{pill_text}</span></div>\n")
        f.write("  <div class='body'><table>\n")
        if isinstance(whois_data, dict):
            for k, v in whois_data.items():
                if isinstance(v, list) and v:
                    v_str = ", ".join(str(x) for x in v)
                else:
                    v_str = str(v) if v is not None else "N/A"
                f.write(f"    <tr><td>{_html_escape(k)}</td><td>{_html_escape(v_str)}</td></tr>\n")
        else:
            f.write(f"    <tr><td colspan='2'>{_html_escape(whois_data)}</td></tr>\n")
        f.write("  </table></div></section>\n")

        f.write("<section class='block'>\n")
        f.write(f"  <div class='head'><div><span class='num'>03</span><span class='name'>Веб-сервер и технологии</span></div>")
        f.write(f"<span class='pill'>{len(techs)} технологий</span></div>\n")
        f.write("  <div class='body'><table>\n")
        if web_server:
            for k, v in web_server.items():
                f.write(f"    <tr><td>{_html_escape(k)}</td><td>{_html_escape(v)}</td></tr>\n")
        else:
            f.write("    <tr><td colspan='2' class='soft'>Заголовки не получены</td></tr>\n")
        if techs:
            f.write(f"    <tr><td>Technologies</td><td>{_html_escape(', '.join(techs))}</td></tr>\n")
        f.write("  </table></div></section>\n")

        f.write("<section class='block'>\n")
        pill_cls = " danger" if missing_headers > 0 else ""
        f.write(f"  <div class='head'><div><span class='num'>04</span><span class='name'>Security Headers</span></div>")
        f.write(f"<span class='pill{pill_cls}'>{missing_headers} / {total_headers} отсутствует</span></div>\n")
        f.write("  <div class='body'>\n")
        if sec_headers:
            for h, status in sec_headers.items():
                cls = "present" if status == "present" else "missing"
                label = "present" if status == "present" else "MISSING"
                f.write(f"    <div class='header-row'><div class='status {cls}'>{label}</div>")
                f.write(f"<div class='name'>{_html_escape(h)}</div></div>\n")
        else:
            f.write("    <div class='list-item soft'>Не удалось проверить</div>\n")
        f.write("  </div></section>\n")

        f.write("<section class='block'>\n")
        pill_cls = " danger" if sensitive_found > 0 else ""
        f.write(f"  <div class='head'><div><span class='num'>05</span><span class='name'>Чувствительные файлы</span></div>")
        f.write(f"<span class='pill{pill_cls}'>{sensitive_found} реально доступно</span></div>\n")
        f.write("  <div class='body'>\n")
        if sensitive:
            for s in sensitive:
                if "POSSIBLY EXPOSED" in s:
                    f.write(f"    <div class='list-item'><span class='danger'>{_html_escape(s)}</span></div>\n")
                elif "SPA fallback" in s:
                    f.write(f"    <div class='list-item'><span class='soft'>{_html_escape(s)}</span></div>\n")
                else:
                    f.write(f"    <div class='list-item'>{_html_escape(s)}</div>\n")
        else:
            f.write("    <div class='list-item soft'>Не проверялись</div>\n")
        f.write("  </div></section>\n")

        f.write("<section class='block'>\n")
        f.write(f"  <div class='head'><div><span class='num'>06</span><span class='name'>TLS / Favicon отпечатки</span></div></div>\n")
        f.write("  <div class='body'><table>\n")
        f.write(f"    <tr><td>TLS SHA256</td><td><code>{_html_escape(sections.get('TLS Fingerprint', 'N/A'))}</code></td></tr>\n")
        f.write(f"    <tr><td>Favicon MD5</td><td><code>{_html_escape(sections.get('Favicon Hash', 'N/A'))}</code></td></tr>\n")
        f.write("  </table></div></section>\n")

        f.write("<section class='block'>\n")
        f.write(f"  <div class='head'><div><span class='num'>07</span><span class='name'>Historical DNS</span></div>")
        f.write(f"<span class='pill'>{len(historical)} IP</span></div>\n")
        f.write("  <div class='body'>\n")
        if historical:
            for ip in historical:
                f.write(f"    <div class='list-item'><code>{_html_escape(ip)}</code></div>\n")
        else:
            f.write("    <div class='list-item soft'>Исторических IP не найдено</div>\n")
        f.write("  </div></section>\n")

        f.write("<section class='block'>\n")
        f.write(f"  <div class='head'><div><span class='num'>08</span><span class='name'>CloudFail</span></div>")
        f.write(f"<span class='pill'>{cf_count} записей</span></div>\n")
        f.write("  <div class='body'>\n")
        if cf:
            for line in cf:
                f.write(f"    <div class='list-item'>{_html_escape(line)}</div>\n")
        else:
            f.write("    <div class='list-item soft'>Данных нет</div>\n")
        f.write("  </div></section>\n")

        f.write("<section class='block'>\n")
        f.write(f"  <div class='head'><div><span class='num'>09</span><span class='name'>Nikto</span></div>")
        f.write(f"<span class='pill'>{nikto_findings_count} findings</span></div>\n")
        f.write("  <div class='body'>\n")
        if isinstance(nikto_data, list):
            if not nikto_data:
                f.write("    <div class='list-item soft'>Findings отсутствуют</div>\n")
            else:
                in_findings = False
                for line in nikto_data:
                    if line.startswith("---"):
                        clean = line.strip("- ")
                        f.write(f"    <div class='findings-header'>{_html_escape(clean)}</div>\n")
                        in_findings = True
                    else:
                        f.write(f"    <div class='list-item'>{_html_escape(line)}</div>\n")
        else:
            f.write(f"    <div class='list-item soft'>{_html_escape(nikto_data)}</div>\n")
        f.write("  </div></section>\n")

        f.write("<section class='block'>\n")
        f.write(f"  <div class='head'><div><span class='num'>10</span><span class='name'>FFUF — найденные пути</span></div>")
        f.write(f"<span class='pill'>{ffuf_count} путей</span></div>\n")
        f.write("  <div class='body'>\n")
        if ffuf:
            for port, results in ffuf.items():
                f.write(f"    <div class='findings-header'>Порт {_html_escape(port)}</div>\n")
                if isinstance(results, list) and results:
                    for r in results[:50]:
                        url = r.get("url", "")
                        status = r.get("status", "")
                        length = r.get("length", "")
                        f.write(f"    <div class='list-item'><code>{_html_escape(url)}</code> ")
                        f.write(f"<span class='soft'>→ HTTP {status} ({length} bytes)</span></div>\n")
                    if len(results) > 50:
                        f.write(f"    <div class='list-item soft'>...и ещё {len(results) - 50}, см. JSON</div>\n")
                elif isinstance(results, list):
                    f.write("    <div class='list-item soft'>Ничего не найдено</div>\n")
                else:
                    f.write(f"    <div class='list-item soft'>{_html_escape(results)}</div>\n")
        else:
            f.write("    <div class='list-item soft'>Веб-портов для фуззинга не обнаружено</div>\n")
        f.write("  </div></section>\n")

        f.write("<footer>")
        f.write("Все сырые логи находятся в папке Logs/ рядом с этим отчётом. ")
        f.write("JSON-версия отчёта: report.json")
        f.write("</footer>\n")

        f.write("</div>\n</body>\n</html>\n")


def main():
    parser = argparse.ArgumentParser(
        description=" "
    )
    parser.add_argument("-u", "--url", help="Target URL (https://example.com)")
    parser.add_argument("-y", "--yes", action="store_true",
                        help="Skip authorization confirmation prompt")
    parser.add_argument("-o", "--output", default=str(DESKTOP),
                        help=f"Base output directory (default: {DESKTOP})")
    parser.add_argument("--ffuf-mode", choices=["short", "full", "ask"], default="ask",
                        help="ffuf scan mode: short (~10 min/port), full (~1h/port), "
                             "ask (interactive prompt). Default: ask")
    args = parser.parse_args()

    print_banner()
    print_warning()

    if not args.yes:
        ans = input(
            C.YELLOW + "Подтверди, что у тебя есть разрешение на сканирование (yes/no): " + C.RESET).strip().lower()
        if ans not in ("yes", "y", "да", "д"):
            print(C.RED + "Отменено." + C.RESET)
            return

    url = args.url or input(C.BLUE + "[+] Введи URL цели: " + C.RESET).strip()
    if not url:
        print(C.RED + "URL не введён. Отмена." + C.RESET)
        return
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    url = url.rstrip("/")

    domain = urllib.parse.urlparse(url).netloc.split(":")[0]
    if not safe_domain(domain):
        print(C.RED + f"Некорректный домен: {domain}" + C.RESET)
        return

    try:
        ip = socket.gethostbyname(domain)
    except Exception as e:
        print(C.RED + f"DNS error: {e}" + C.RESET)
        return

    ffuf_mode = args.ffuf_mode
    if ffuf_mode == "ask":
        print()
        print(C.HEAD + "─" * 60 + C.RESET)
        print(C.HEAD + C.BOLD + "  Выбери режим ffuf:" + C.RESET)
        print(C.HEAD + "─" * 60 + C.RESET)
        print(f"  {C.INFO}1{C.RESET}  Короткое сканирование (~10 минут на порт)")
        print(f"     {C.SOFT} {C.RESET}")
        print()
        print(f"  {C.INFO}2{C.RESET}  Полное сканирование (~1 час на порт)")
        print(C.HEAD + "─" * 60 + C.RESET)

        while True:
            choice = input(C.INFO + "  Введи 1 или 2: " + C.RESET).strip()
            if choice == "1":
                ffuf_mode = "short"
                print(C.OK + "  Выбран короткий режим" + C.RESET)
                break
            elif choice == "2":
                ffuf_mode = "full"
                print(C.OK + "  Выбран полный режим" + C.RESET)
                break
            else:
                print(C.WARN + "  Введи 1 или 2" + C.RESET)
        print()

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    base_dir = Path(args.output) / f"penta_scan_{domain}_{ts}"
    logs_dir = base_dir / "Logs"
    logs_dir.mkdir(parents=True, exist_ok=True)

    logger = setup_logging(logs_dir / "scan.log")

    logger.info(f"=== START ===")
    logger.info(f"Target: {url}")
    logger.info(f"Domain: {domain}")
    logger.info(f"IP:     {ip}")
    logger.info(f"Output: {base_dir}")

    start_total = time.time()

    sections = {}

    log_section(logger, "NMAP")
    ports = run_nmap(logger, ip, logs_dir)
    sections["Open Ports"] = [
        f"{p['port']}/tcp - {p['service']}" + (f" ({p['version']})" if p.get('version') else "")
        for p in ports
    ]

    log_section(logger, "WHOIS")
    sections["WHOIS"] = run_whois(logger, domain, logs_dir)

    logger.info("Пауза 5 минут перед Nikto (ждём остывания WAF-бана)")
    time.sleep(300)

    log_section(logger, "NIKTO")
    sections["Nikto"] = run_nikto(logger, url, logs_dir)

    logger.info("Пауза 2 минуты перед HTTP-модулями")
    time.sleep(120)

    log_section(logger, "HTTP MODULES")
    headers = analyze_headers(url)
    sections["Web Server"] = headers
    sections["Technologies"] = detect_technologies(headers)
    sections["Security Headers"] = check_security_headers(url)
    sections["Sensitive Files"] = check_sensitive_files(url)
    sections["TLS Fingerprint"] = get_tls_fingerprint(ip, domain)
    sections["Favicon Hash"] = get_favicon_hash(url)
    sections["Historical DNS"] = get_historical_dns(domain)

    log_section(logger, "CLOUDFAIL")
    sections["CloudFail Summary"] = run_cloudfail(logger, domain, logs_dir)

    log_section(logger, "FFUF")
    sections["FFUF Results"] = run_ffuf(logger, domain, ports, logs_dir, mode=ffuf_mode)

    duration_sec = int(time.time() - start_total)
    duration = f"{duration_sec // 60} мин {duration_sec % 60} сек"

    report = {
        "target": url,
        "domain": domain,
        "ip": ip,
        "timestamp": ts,
        "datetime": datetime.now().strftime("%d.%m.%Y %H:%M:%S"),
        "duration": duration,
        "sections": sections,
    }

    json_path = base_dir / "report.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False, default=str)

    md_path = base_dir / "FINAL_REPORT.md"
    generate_markdown_report(report, md_path)

    html_path = base_dir / "FINAL_REPORT.html"
    generate_html_report(report, html_path)

    logger.info(f"=== COMPLETE ({duration}) ===")

    print()
    print(C.HEAD + "─" * 70 + C.RESET)
    print(C.OK + C.BOLD + "  СКАН ЗАВЕРШЁН" + C.RESET)
    print(C.HEAD + "─" * 70 + C.RESET)
    print(f"   Папка скана:     {C.INFO}{base_dir}{C.RESET}")
    print(f"   HTML отчёт:      {C.INFO}{html_path}{C.RESET}")
    print(f"   Markdown отчёт:  {C.INFO}{md_path}{C.RESET}")
    print(f"   JSON-данные:     {C.INFO}{json_path}{C.RESET}")
    print(f"   Сырые логи:      {C.INFO}{logs_dir}{C.RESET}")
    print(f"   Длительность:    {C.SOFT}{duration}{C.RESET}")
    print(C.HEAD + "─" * 70 + C.RESET)
    print()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(C.RED + "\n\nПрервано пользователем." + C.RESET)
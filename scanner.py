import os
import re
import base64
import requests
import whois
from urllib.parse import urlparse
from datetime import datetime, timezone

VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

def extract_urls(text: str) -> list:
    """Mengambil semua URL http/https dari dalam teks pesan."""
    pattern = r'(https?://[^\s<>"]+|www\.[^\s<>"]+)'
    urls = re.findall(pattern, text)
    return [u if u.startswith("http") else f"http://{u}" for u in urls]

def extract_domain(url: str) -> str:
    parsed = urlparse(url)
    return parsed.netloc.split(":")[0].removeprefix("www.")

def check_whois(url: str) -> dict:
    domain = extract_domain(url)
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if not creation_date:
            return {"domain": domain, "info": "Tanggal registrasi WHOIS tidak tersedia."}

        if creation_date.tzinfo is None:
            creation_date = creation_date.replace(tzinfo=timezone.utc)
        age_days = (datetime.now(timezone.utc) - creation_date).days
        return {
            "domain": domain,
            "created": creation_date.strftime("%Y-%m-%d"),
            "age_days": age_days,
            "info": f"Terdaftar {age_days} hari lalu ({creation_date.strftime('%Y-%m-%d')})"
        }
    except Exception:
        return {"domain": domain, "info": "Gagal mengambil data WHOIS (kemungkinan dibatasi server TLD)."}

def check_virustotal(url: str) -> dict:
    if not VT_API_KEY:
        return {"info": "API Key VirusTotal belum diatur."}
    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        headers = {"x-apikey": VT_API_KEY}
        resp = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers, timeout=10)

        if resp.status_code == 200:
            stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            total = sum(stats.values())
            return {
                "malicious": malicious,
                "suspicious": suspicious,
                "total": total,
                "info": f"{malicious} berbahaya, {suspicious} mencurigakan dari {total} vendor keamanan."
            }
        elif resp.status_code == 404:
            return {"info": "URL belum pernah dipindai di database VirusTotal (waspada tautan baru)."}
        else:
            return {"info": f"Status VirusTotal: HTTP {resp.status_code}"}
    except Exception as e:
        return {"info": f"Error koneksi VirusTotal: {str(e)}"}
import re
import json
import datetime
import requests
from collections import defaultdict

TARGET = input("\n  Enter target domain (e.g. testphp.vulnweb.com): ").strip()

def planning_phase(target):
    print("\n" + "="*60)
    print("PHASE 1: PLANNING")
    print("="*60)
    plan = {
        "target": target,
        "objective": "Map the real attack surface using live internet data",
        "scope": ["subdomains", "DNS records", "IPs", "certificates"],
        "start_time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    print(f"  Target     : {plan['target']}")
    print(f"  Objective  : {plan['objective']}")
    print(f"  Scope      : {', '.join(plan['scope'])}")
    print(f"  Started At : {plan['start_time']}")
    return plan

def collection_phase(target):
    print("\n" + "="*60)
    print("PHASE 2: COLLECTION (Live Internet Queries)")
    print("="*60)
    raw_data = {}

    print("\n  [*] Querying subdomains from HackerTarget...")
    try:
        url = f"https://api.hackertarget.com/hostsearch/?q={target}"
        response = requests.get(url, timeout=10)
        if response.status_code == 200 and "error" not in response.text.lower():
            raw_data["subdomains"] = response.text
            lines = response.text.strip().split("\n")
            print(f"  [+] Found {len(lines)} subdomains")
        else:
            raw_data["subdomains"] = ""
            print("  [-] No subdomains returned")
    except Exception as e:
        raw_data["subdomains"] = ""
        print(f"  [!] Failed: {e}")

    print("\n  [*] Querying DNS records from HackerTarget...")
    try:
        url = f"https://api.hackertarget.com/dnslookup/?q={target}"
        response = requests.get(url, timeout=10)
        if response.status_code == 200:
            raw_data["dns_records"] = response.text
            print(f"  [+] DNS records retrieved")
        else:
            raw_data["dns_records"] = ""
            print("  [-] No DNS records returned")
    except Exception as e:
        raw_data["dns_records"] = ""
        print(f"  [!] Failed: {e}")

    print("\n  [*] Querying SSL certificates from crt.sh...")
    try:
        url = f"https://crt.sh/?q=%25.{target}&output=json"
        response = requests.get(url, timeout=10)
        if response.status_code == 200:
            certs = response.json()
            cert_text = " ".join([c.get("name_value", "") for c in certs[:20]])
            raw_data["ssl_certs"] = cert_text
            print(f"  [+] Found {len(certs)} certificate records")
        else:
            raw_data["ssl_certs"] = ""
            print("  [-] No certificates returned")
    except Exception as e:
        raw_data["ssl_certs"] = ""
        print(f"  [!] Failed: {e}")

    print("\n  [*] Querying IP geolocation from ip-api.com...")
    try:
        url = f"http://ip-api.com/json/{target}"
        response = requests.get(url, timeout=10)
        if response.status_code == 200:
            geo = response.json()
            geo_text = (
                f"IP:{geo.get('query','')} "
                f"Country:{geo.get('country','')} "
                f"City:{geo.get('city','')} "
                f"ISP:{geo.get('isp','')} "
                f"Org:{geo.get('org','')}"
            )
            raw_data["geolocation"] = geo_text
            print(f"  [+] IP geolocation retrieved")
            print(f"      IP      : {geo.get('query','')}")
            print(f"      Country : {geo.get('country','')}")
            print(f"      City    : {geo.get('city','')}")
            print(f"      ISP     : {geo.get('isp','')}")
        else:
            raw_data["geolocation"] = ""
            print("  [-] No geolocation returned")
    except Exception as e:
        raw_data["geolocation"] = ""
        print(f"  [!] Failed: {e}")

    return raw_data

def processing_phase(raw_data):
    print("\n" + "="*60)
    print("PHASE 3: PROCESSING (AI Pattern Recognition)")
    print("="*60)
    patterns = {
        "subdomains":   r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b",
        "ip_addresses": r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
        "emails":       r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    }
    extracted = defaultdict(list)
    for source, text in raw_data.items():
        if not text:
            continue
        print(f"\n  Scanning: {source}")
        for name, pattern in patterns.items():
            found = list(set(re.findall(pattern, text, re.IGNORECASE)))
            if found:
                extracted[name].extend(found)
                print(f"    [{name}] => {found[:5]}")
    return dict(extracted)

def analysis_phase(extracted_data, raw_data):
    print("\n" + "="*60)
    print("PHASE 4: ANALYSIS (Attack Surface Prediction)")
    print("="*60)
    risk_score = 0
    surface = []
    checks = {
        "subdomains":   ("Subdomains discovered - expanded attack surface", 20),
        "ip_addresses": ("IP addresses exposed - network mapping possible", 25),
        "emails":       ("Emails found - phishing attack possible",         20),
    }
    for dtype, (msg, score) in checks.items():
        if dtype in extracted_data and extracted_data[dtype]:
            risk_score += score
            surface.append(msg)
            print(f"  [RISK +{score}] {msg}")
    if raw_data.get("ssl_certs"):
        risk_score += 15
        surface.append("SSL certificate history found")
        print(f"  [RISK +15] SSL certificate history found")
    if raw_data.get("dns_records"):
        risk_score += 15
        surface.append("DNS records exposed - infrastructure mapping possible")
        print(f"  [RISK +15] DNS records exposed")
    level = (
        "CRITICAL" if risk_score >= 80
        else "HIGH" if risk_score >= 50
        else "MEDIUM" if risk_score >= 25
        else "LOW"
    )
    print(f"\n  TOTAL RISK SCORE : {risk_score}")
    print(f"  THREAT LEVEL     : {level}")
    return surface, level, risk_score

def dissemination_phase(plan, extracted, surface, level, score):
    print("\n" + "="*60)
    print("PHASE 5: DISSEMINATION (Intelligence Report)")
    print("="*60)
    report = {
        "target":         plan["target"],
        "generated_at":   datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "threat_level":   level,
        "risk_score":     score,
        "attack_surface": surface,
        "findings":       {k: v[:5] for k, v in extracted.items()}
    }
    print(json.dumps(report, indent=4))
    return report

def feedback_phase(report):
    print("\n" + "="*60)
    print("PHASE 6: FEEDBACK (Continuous Monitoring)")
    print("="*60)
    print(f"  [*] Target          : {report['target']}")
    print(f"  [*] Threat Level    : {report['threat_level']}")
    print(f"  [*] Risk Score      : {report['risk_score']}")
    print(f"  [*] Next Scan       : In 24 hours")
    print(f"  [*] Recommendation  : Review all exposed subdomains and IPs")

def main():
    print("AI-DRIVEN OSINT FRAMEWORK - LIVE INTERNET VERSION")
    plan = planning_phase(TARGET)
    raw_data = collection_phase(TARGET)
    extracted = processing_phase(raw_data)
    surface, level, score = analysis_phase(extracted, raw_data)
    report = dissemination_phase(plan, extracted, surface, level, score)
    feedback_phase(report)
    print("OSINT CYCLE COMPLETE")

main()
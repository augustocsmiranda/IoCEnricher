import requests


def query_virustotal(ioc_value: str, ioc_type: str, api_key: str) -> dict:
    headers = {"x-apikey": api_key}

    endpoints = {
        "ip": f"https://www.virustotal.com/api/v3/ip_addresses/{ioc_value}",
        "domain": f"https://www.virustotal.com/api/v3/domains/{ioc_value}",
        "hash": f"https://www.virustotal.com/api/v3/files/{ioc_value}",
    }

    if ioc_type not in endpoints:
        return {"error": "Tipo de IOC não suportado no VirusTotal."}

    response = requests.get(endpoints[ioc_type], headers=headers, timeout=20)

    if response.status_code != 200:
        return {
            "error": f"Erro VirusTotal: {response.status_code}",
            "details": response.text
        }

    data = response.json()
    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})

    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)

    return {
        "source": "VirusTotal",
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "score": malicious + suspicious
    }
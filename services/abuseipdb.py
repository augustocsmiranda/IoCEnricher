import requests


def query_abuseipdb(ip: str, api_key: str) -> dict:
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {
        "Key": api_key,
        "Accept": "application/json"
    }
    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90
    }

    response = requests.get(url, headers=headers, params=params, timeout=20)

    if response.status_code != 200:
        return {
            "error": f"Erro AbuseIPDB: {response.status_code}",
            "details": response.text
        }

    data = response.json().get("data", {})

    return {
        "source": "AbuseIPDB",
        "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
        "country_code": data.get("countryCode"),
        "usage_type": data.get("usageType"),
        "isp": data.get("isp"),
        "domain": data.get("domain"),
        "total_reports": data.get("totalReports", 0),
        "score": data.get("abuseConfidenceScore", 0) // 10
    }
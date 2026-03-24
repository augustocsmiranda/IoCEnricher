import requests


def query_otx(ioc_value: str, ioc_type: str, api_key: str) -> dict:
    headers = {"X-OTX-API-KEY": api_key}

    endpoints = {
        "ip": f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ioc_value}/general",
        "domain": f"https://otx.alienvault.com/api/v1/indicators/domain/{ioc_value}/general",
        "hash": f"https://otx.alienvault.com/api/v1/indicators/file/{ioc_value}/general",
    }

    if ioc_type not in endpoints:
        return {"error": "Tipo de IOC não suportado no OTX."}

    response = requests.get(endpoints[ioc_type], headers=headers, timeout=20)

    if response.status_code != 200:
        return {
            "error": f"Erro OTX: {response.status_code}",
            "details": response.text
        }

    data = response.json()
    pulse_info = data.get("pulse_info", {})
    pulses = pulse_info.get("count", 0)

    return {
        "source": "OTX",
        "pulse_count": pulses,
        "score": min(pulses, 10)
    }
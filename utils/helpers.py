import re


def detect_ioc_type(value: str) -> str:
    value = value.strip()

    ip_pattern = r"^(?:\d{1,3}\.){3}\d{1,3}$"
    domain_pattern = r"^(?!:\/\/)([a-zA-Z0-9-_]+\.)+[a-zA-Z]{2,}$"
    hash_pattern = r"^[A-Fa-f0-9]{32,64}$"

    if re.match(ip_pattern, value):
        return "ip"
    if re.match(domain_pattern, value):
        return "domain"
    if re.match(hash_pattern, value):
        return "hash"
    return "unknown"


def risk_label(score: int) -> str:
    if score >= 8:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    if score >= 1:
        return "LOW"
    return "UNKNOWN"
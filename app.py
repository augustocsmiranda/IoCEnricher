import os
from pathlib import Path
from dotenv import load_dotenv

from services.virustotal import query_virustotal
from services.abuseipdb import query_abuseipdb
from services.otx import query_otx
from utils.helpers import detect_ioc_type, risk_label


def main():
    
    env_path = Path(__file__).resolve().parent / ".env"
    load_dotenv(dotenv_path=env_path)

    vt_api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    abuse_api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    otx_api_key = os.getenv("OTX_API_KEY", "").strip()

    print("VT carregada:", bool(vt_api_key))
    print("ABUSE carregada:", bool(abuse_api_key))
    print("OTX carregada:", bool(otx_api_key))

    ioc_value = input("Digite o IOC (IP, domínio ou hash): ").strip()
    ioc_type = detect_ioc_type(ioc_value)

    if ioc_type == "unknown":
        print("IOC inválido ou não reconhecido.")
        return

    print(f"\n[+] Tipo detectado: {ioc_type}")
    print(f"[+] Consultando IOC: {ioc_value}\n")

    results = []
    successful_sources = 0

    if vt_api_key:
        vt_result = query_virustotal(ioc_value, ioc_type, vt_api_key)
        results.append(vt_result)
    else:
        print("[!] VirusTotal API Key não configurada.")

    if ioc_type == "ip":
        if abuse_api_key:
            abuse_result = query_abuseipdb(ioc_value, abuse_api_key)
            results.append(abuse_result)
        else:
            print("[!] AbuseIPDB API Key não configurada.")

    if otx_api_key:
        otx_result = query_otx(ioc_value, ioc_type, otx_api_key)
        results.append(otx_result)
    else:
        print("[!] OTX API Key não configurada.")

    total_score = 0

    for result in results:
        print("=" * 50)
        source = result.get("source", "Fonte desconhecida")
        print(f"Fonte: {source}")

        if "error" in result:
            print(f"Erro: {result['error']}")
            if "details" in result:
                print(f"Detalhes: {result['details']}")
            continue

        successful_sources += 1

        for key, value in result.items():
            if key not in ("source", "score"):
                print(f"{key}: {value}")

        total_score += result.get("score", 0)

    print("=" * 50)

    if successful_sources == 0:
        print("Score consolidado: N/A")
        print("Risco final: UNKNOWN")
        print("Motivo: nenhuma fonte respondeu com sucesso.")
        return

    print(f"Score consolidado: {total_score}")
    print(f"Risco final: {risk_label(total_score)}")


if __name__ == "__main__":
    main()
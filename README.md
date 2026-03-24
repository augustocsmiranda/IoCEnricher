# IOC Enricher

Projeto em Python para enriquecimento de IOC (IP, domínio e hash), consultando múltiplas fontes de threat intelligence.

## Funcionalidades
- Identificação automática do tipo de IOC
- Consulta ao VirusTotal
- Consulta ao AbuseIPDB
- Consulta ao AlienVault OTX
- Consolidação de score de risco

## Tecnologias
- Python
- Requests
- Python-dotenv

## Como usar

### 1. Clone o projeto
```bash
git clone https://github.com/augustocsmiranda/IoCEnricher.git
cd ioc-enricher
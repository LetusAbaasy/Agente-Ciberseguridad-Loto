---
name: analizando-bolsas-de-pago-de-ransomware
description: 'Rastrea flujos de pago criptográficos de ransomware mediante herramientas de análisis blockchain como Chainalysis Reactor, WalletExplorer y APIs de blockchain.com, identificando clusters de billeteras y rastreando el movimiento de fondos mediante mezcladores y exchanges para apoyar la atribución a las fuerzas del orden. Usa cuando se trate de rastrear pagos en bitcoin de ransomware, realizar forense de billeteras criptográficas o recopilar inteligencia sobre amenazas en pagos de extorsión.

  '
domain: ciberseguridad
subdomain: defensa-contra-ransomware
tags:
- ransomware
- blockchain
- cryptocurrency
- forensics
- threat-intelligence
- bitcoin
nist_csf:
- PR.DS-11
- RS.MA-01
- RC.RP-01
- PR.IR-01
mitre_attack:
- T1657
- T1486
mitre_f3:
  tactics:
  - monetization
  - stealth
  techniques:
  - id: F1018
    nombre: Convertir una criptomoneda
    táctica: monetization
    fuente: f3
  - id: F1017
    nombre: Conversión a instrumentos monétarios físicos
    táctica: monetization
    fuente: f3
  - id: F1017.001
    nombre: 'Conversión a instrumentos monétarios físicos: Efectivo'
    táctica: monetization
    fuente: f3
  - id: F1047
    nombre: Transferencia de fondos
    táctica: monetization
    fuente: f3
  - id: F1045
    nombre: Estructuración
    táctica: stealth
    fuente: f3
---
# Análisis de Billeteras de Pago de Ransomware

## Cuándo usarlo

- Una organización ha sido afectada por ransomware y la nota de rescate contiene una dirección de billetera Bitcoin o criptomoneda que requiere investigación
- Las fuerzas del orden o los responsables de incidentes necesitan rastrear dónde fluyeron los pagos de rescate después de que la víctima haya pagado
- Los analistas de inteligencia de amenazas están atribuyendo campañas de ransomware al agrupar infraestructura de pago a través de incidentes
- Los investigadores necesitan determinar si un grupo de ransomware está reutilizando infraestructura de billeteras en múltiples víctimas
- Equipos de cumplimiento o legales necesitan evidencia de flujos de fondos para procesamientos judiciales, aplicación de sanciones o reclamaciones de seguros

**No uses** esta habilidad para interceptar pagos o interactuar directamente con operadores de ransomware. Todo el análisis debe ser pasivo y solo lectura contra datos públicos de blockchain.

## Requisitos previos

- Python 3.8+ con las bibliotecas `requests`, ``, `json`, ``, and `hashlib`
- Acceso a APIs de exploradores de blockchain (blockchain.com, WalletExplorer.com, Blockstream.info)
- Familiaridad con el modelo de transacciones Bitcoin (UTXOs, inputs, outputs, direcciones de cambio)
- Conocimiento de técnicas comunes de obfuscar (mezcladores, tumbler, cadenas de peeling, swaps intercadenas)
- Opcional: Licencia de Chainalysis Reactor para análisis empresarial de clusters
- Opcional: OXT.me para visualización avanzada de grafos de transacciones

## Flujo de trabajo

### Paso 1: Extrae la Dirección de Billetera de la Nota de Rescate

Analiza la nota de rescate para identificar las direcciones de pago:

```
Common address formats:
  Bitcoin (P2PKH):   1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa  (starts with 1)
  Bitcoin (P2SH):    3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy  (starts with 3)
  Bitcoin (Bech32):  bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq (starts with bc1)
  Monero:            4... (95 characters, much harder to trace)
  Ethereum:          0x... (40 hex chars)
```

### Paso 2: Consulta el Explorador de Blockchain para Historial de Transacciones

Recupera todas las transacciones asociadas con la billetera:

```python
import requests

def get_wallet_transactions(address):
    """Query blockchain.com API for address transactions."""
    url = f"https://blockchain.info/rawaddr/{address}"
    resp = requests.get(url, timeout=30)
    resp.raise_for_status()
    data = resp.json()
    return {
        "address": address,
        "n_tx": data.get("n_tx", 0),
        "total_received_satoshi": data.get("total_received", 0),
        "total_sent_satoshi": data.get("total_sent", 0),
        "final_balance_satoshi": data.get("final_balance", 0),
        "transactions": data.get("txs", []),
    }
```

### Paso 3: Mapea el Flujo de Fondos e Identifica Clusters

Rastrea los outputs de la billetera de rescate hacia direcciones descendientes:

```
Fund Flow Analysis:
â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”
Victim Payment â”€â”€â–º Ransom Wallet â”€â”€â–º Consolidation Wallet
                                  â”œâ”€â–º Mixer/Tumbler Service
                                  â”œâ”€â–º Exchange Deposit Address
                                  â””â”€â–º Peel Chain (sequential small outputs)

Key indicators:
  - Consolidation: Multiple ransom payments aggregated into one wallet
  - Peel chains: Sequential transactions with diminishing outputs
  - Mixer usage: Funds sent to known mixer addresses (Wasabi, Samourai, ChipMixer)
  - Exchange cashout: Deposits to known exchange wallets (Binance, Kraken hot wallets)
```

### Paso 4: Cross-Reference con Bases de Datos de Billeteras Conocidas

Verifica las direcciones contra infraestructura conocida de ransomware:

```python
# Check WalletExplorer for entity identification
def check_wallet_explorer(address):
    url = f"https://www.walletexplorer.com/api/1/address?address={address}&caller=research"
    resp = requests.get(url, timeout=30)
    data = resp.json()
    return {
        "wallet_id": data.get("wallet_id"),
        "label": data.get("label", "Unknown"),
        "is_exchange": data.get("is_exchange", False),
    }
```

### Paso 5: Genera Informe de Atribución

Compila los hallazgos en un informe estructurado de inteligencia:

```
RANSOMWARE WALLET ANALYSIS REPORT
====================================
Ransom Address:      bc1q...xyz
Family Attribution:  LockBit 3.0 (based on ransom note format)
Total Received:      4.25 BTC ($178,500 at time of payment)
Total Sent:          4.25 BTC (wallet fully drained)
Number of Payments:  3 (likely 3 separate victims)

FUND FLOW:
  Payment 1: 1.5 BTC â†’ Consolidation wallet â†’ Binance deposit
  Payment 2: 1.0 BTC â†’ Wasabi Mixer â†’ Unknown
  Payment 3: 1.75 BTC â†’ Peel chain (12 hops) â†’ OKX deposit

CLUSTER ANALYSIS:
  Related wallets: 47 addresses identified in same cluster
  Total cluster volume: 156.3 BTC ($6.5M USD)
  First activity: 2024-01-15
  Last activity: 2024-09-22
```

## Verificación

- Confirma que el formato de la dirección de billetera es válido antes de realizar consultas a APIs
- Cross-reference los timestamps de transacciones con cronologías conocidas del incidente
- Valida las asociaciones de clusters mediante la heurística de propiedad común de inputs
- Compara hallazgos contra la lista OFAC SDN para verificar direcciones sancionadas
- Verifica la atribución a exchanges contra múltiples fuentes (WalletExplorer, OXT, Chainalysis)

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **UTXO** | Salida de transacción no gastada; la unidad fundamental de Bitcoin que rastrea la propiedad mediante una cadena de transacciones |
| **Análisis de Cluster** | Agrupamiento de múltiples direcciones Bitcoin consideradas controladas por el mismo ente mediante heurísticas de propiedad común de inputs y direcciones de cambio |
| **Cadena de Peeling** | Un patrón de lavado donde los fondos se envían mediante muchas transacciones secuenciales, cada una retirando una pequeña cantidad a una nueva dirección |
| **CoinJoin/Mixer** | Técnicas de privacidad que combinan múltiples transacciones de usuarios para obscurecer el vínculo entre remitente y destinatario |
| **Propiedad Común de Entradas** | Heurística que asume que todos los inputs de una sola transacción son controlados por el mismo ente |

## Herramientas & Sistemas

- **Chainalysis Reactor**: Plataforma empresarial para investigación blockchain con atribución de entidades y rastreo intercadena
- **WalletExplorer**: Herramienta gratuita que agrupa direcciones Bitcoin y etiqueta servicios conocidos (billeteras, mezcladores, mercados)
- **OXT.me**: Visualización avanzada de transacciones Bitcoin con análisis gráfico de UTXOs
- **Blockstream.info**: Explorador abierto de Bitcoin con acceso completo a su API
- **API de blockchain.com**: API gratuita para consultas de saldos y historiales de transacciones de direcciones Bitcoin
- **Lista SDN OFAC**: Lista de direcciones sancionadas por el Tesoro de EE.UU. para verificación de cumplimiento
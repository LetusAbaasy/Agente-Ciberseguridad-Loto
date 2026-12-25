---
name: auditoria-foundry-smart-contract-seguridad
description: >-
  Auditoría de seguridad previa a la despliegue de contratos inteligentes Solidity en un proyecto Foundry.
  Combina análisis estático (Slither, Aderyn), ejecución simbólica (Mythril) y pruebas basadas en propiedades (forge fuzz + tests de invariantes con handlers) para detectar reentrancia, control de acceso, manipulación de oracle/precios y errores aritméticos antes del despliegue en una cadena EVM. También impone buena práctica de claves (sin claves privadas en texto plano, almacenamiento cifrado de keystore) y un flujo seguro de despliegue. Úsalo al escribir, revisar, probar o desplegar contratos Solidity/Foundry, al construir una dApp, o al trabajar con forge/cast/anvil, MetaMask, Web3/DeFi.
domain: ciberseguridad
subdomain: seguridad-blockchain
tags:
  - solidity
  - foundry
  - forge
  - smart-contract
  - slither
  - aderyn
  - mythril
  - reentrancia
  - defi
  - web3
  - testing-de-propiedades
  - auditar
based_on: mukul975/analizando-vulnerabilidades-en-contratos-inteligentes-ethereum
swc_registry: https://swcregistry.io/
mitre_attack:
  - T1190
  - T1059
---
# Auditoría de seguridad de contratos inteligentes Foundry

## Descripción general

Los contratos inteligentes desplegados son **inmutables** y custodian **fondos reales**, por lo que un error enviado a la mainnet no puede ser parcheado — solo puede ser explotado. La mayoría de las pérdidas catastróficas en DeFi provienen de un pequeño conjunto de clases recurrentes: reentrancia, control de acceso roto, manipulación de oracle/precios y operaciones aritméticas o llamadas externas sin verificar.

Esta habilidad ejecuta una **auditoría previa al despliegue con defensa en profundidad**, combinando cuatro técnicas independientes que capturan lo que las otras pueden pasar por alto:

1. **Análisis estático** — `slither` (90+ detectores) y `aderyn` (Cyfrin, Rust) escanean el AST/IR en segundos para patrones anti-patrón conocidos.
2. **Ejecución simbólica** — `mythril` (opcional, lento) explora caminos de ejecución y resuelve SMT para errores profundos de aritmética/reentrancia.
3. **Pruebas basadas en propiedades** — `forge test` con **fuzzing** (`testFuzz_*`) y **tests de invariantes** (`invariant_*` + contratos handler con variables fantasma) demuestran que las propiedades del protocolo se mantienen a través de millones de secuencias aleatorias.
4. **Revisión manual + buena práctica de claves** — una lista de verificación estructurada (ver 
eferences/vulnerability-checklist.md`) y auditoría de secretos/keystore para que ninguna clave privada exista en texto plano, y el despliegue se realice mediante un keystore cifrado (ver 
eferences/secure-deployment-and-keys.md`).

Esta habilidad es **de lado del desarrollador y previa al despliegue** — debe ejecutarse por el ingeniero que está construyendo el contrato, no por una SOC después de un incidente. Los hallazgos bloquean el despliegue: cualquier hallazgo estático alto/crítico, prueba fallida, clave filtrada o cobertura baja = **FALLO**.

## Cuándo usarlo

- Antes de desplegar cualquier contrato Solidity a una cadena EVM testnet o mainnet.
- Al escribir o revisar un proyecto Foundry (`foundry.toml`, `src/`, `test/`, `script/`).
- Cuando el contrato maneja valor: tokens (ERC-20/721/1155), vaults, staking, AMMs, puentes, gobernanza.
- Al añadir fuzz o tests de invariantes, o cuando la cobertura de funciones que mueven valor es desconocida.
- Al conectar scripts de despliegue — las claves de verificación están en un keystore cifrado, no en texto plano `.env`.
- Al integrar un oracle de precios, llamada externa, `delegatecall`, o proxy upgradeable.
- Al triage del informe de Slither/Aderyn y necesitar separar errores reales de falsos positivos.

## Requisitos previos

- **Foundry** instalado (`forge`, `cast`, `anvil`): `curl -L https://foundry.paradigm.xyz | bash && foundryup`
- **Slither** + solc: `pip install slither-analyzer` y `solc-select install <ver> && solc-select use <ver>`
- **Aderyn** (recomendado): `cargo install aderyn` (o `npm i -g @cyfrin/aderyn`)
- **Mythril** (opcional, ejecución simbólica lenta): `pip install mythril`
- **gitleaks** (escaneo de filtraciones de claves): ver la habilidad complementaria `implementing-secret-scanning-with-gitleaks`
- Un proyecto Foundry que **compile** (`forge build` exitoso) — los analizadores necesitan artefactos de compilación.
- Solidity ^0.8.x se asume (comprobación interna de desbordamiento); contratos pre-0.8 requieren revisión adicional SafeMath.

> Instala las herramientas Python en un virtualenv (recomendado en distribuciones externamente gestionadas). Nunca ejecute análisis contra código fuente no confiable en una máquina con wallets financiados desbloqueados.

## Pasos

### Paso 1: Construir y verificar el proyecto

```bash
forge build                    # analyzers require fresh artifacts
forge fmt --check              # style gate (optional)
cat foundry.toml               # note solc version, optimizer, remappings, evm_version
```

### Paso 2: Análisis estático (rápido, ejecutar cada vez)

```bash
# Slither â€” full project (uses foundry.toml + remappings automatically)
slither . --json slither-report.json

# Aderyn â€” Cyfrin Rust analyzer, complementary detectors
aderyn . -o aderyn-report.json
```

O ejecute el orquestador empaquetado que ejecuta ambos, deduplica y bloquea el resultado:

```bash
python3 scripts/agent.py --project . --output audit-report.json
```

### Paso 3: Ejecución simbólica en contratos críticos (opcional, lento)

```bash
# Only on the highest-value contract(s) â€” Mythril is path-explosive
myth analyze src/Vault.sol --solc-json mythril.config.json --execution-timeout 300 -o json
# or: python3 scripts/agent.py --project . --mythril src/Vault.sol
```

### Paso 4: Pruebas basadas en propiedades — fuzz + invariantes

```bash
forge test -vvv                                  # unit + fuzz tests
forge coverage --report summary                  # coverage of value-moving code
forge test --match-test invariant_ -vvv          # invariant suite (handler-based)
```

Cada contrato que mueve valor debería tener **tests de invariantes con un handler** (entradas acotadas, variables fantasma, `targetContract(handler)`) — no solo tests unitarios. Ver 
eferences/api-reference.md` para el patrón del handler, y escriba a
`test_RevertWhen_*` (con `vm.expectRevert`) para cada guard de control de acceso.

### Paso 5: Revisión manual contra la lista de verificación

Recorra 
eferences/vulnerability-checklist.md` para cada contrato: reentrancia
(checks-effects-interactions / `nonReentrant`), control de acceso, manipulación de oracle,
`delegatecall`/layout de almacenamiento proxy, valores devueltos sin verificar, `tx.origin`, aleatoriedad débil,
DoS, front-running/MEV y trampas específicas de ERC (race approve, fee-on-transfer, rebasing).

### Paso 6: Buenas prácticas de claves y despliegue seguro

```bash
gitleaks detect --no-banner            # no private keys / mnemonics / .env committed
git ls-files | grep -E '\.env$|keystore' && echo "WARN: secrets tracked by git"

# Import the deploy key ONCE into an encrypted keystore â€” never a plaintext PRIVATE_KEY env
cast wallet import deployer --interactive

# Deploy via the keystore account (testnet first), simulate before --broadcast
forge script script/Deploy.s.sol --account deployer --rpc-url <testnet> --broadcast --verify
```

Ver 
eferences/secure-deployment-and-keys.md` para las reglas completas de hardening
(higiene MetaMask, wallet hardware para mainnet, confianza en RPC, verificación post-despliegue).

### Paso 7: Triage y informe

Combine resultados de Slither + Aderyn + Mythril + pruebas, deduplique por (archivo, línea), elimine falsos positivos confirmados, clasifique por explotabilidad × impacto financiero y mapee cada uno a su ID SWC. El orquestador emite `audit-report.json` con una puerta PASS/FAIL.

## Salida esperada

Un informe de auditoría en JSON que lista hallazgos con **identificadores SWC**, severidad, herramienta fuente, contrato/fución/línea afectada y remedio; además del resumen de pruebas/cobertura y un único **PASS / FAIL** para la puerta de despliegue. FALLO en cualquier hallazgo estático alto/crítico, prueba fallida, secreto filtrado o cobertura por debajo del umbral configurado en código que mueve valor.
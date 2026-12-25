---
name: validacion-de-arranque-medido-y-atestacion-tpm
description: Verifica la integridad del arranque medido de TPM 2.0 y la atestación
  remota con tpm2-tools: lectura de PCR (tpm2_pcrread), reproducción del registro
  de eventos de arranque, generación y comprobación de cotizaciones firmadas
  (tpm2_quote/tpm2_checkquote) y sellado de secretos a una política PCR. Úselo para
  confirmar que un sistema inició firmware/kernel confiable para la postura de
  dispositivos Zero Trust, detectar manipulación en la cadena de arranque mediante
  desviaciones de PCR o crear una línea base de valores de referencia para la
  atestación de la flota.
domain: cybersecurity
subdomain: hardware-firmware-security
tags:
- seguridad-de-hardware-y-firmware
- tpm
- arranque-medido
- atestacion-remota
- pcr
- tpm2-tools
- verificacion-de-integridad
- computacion-confiable
nist_csf:
- PR.PS-01
mitre_attack:
- T1542
---
# Validación de arranque medido y atestación TPM

> **Aviso legal:** Realice operaciones de TPM únicamente en sistemas que posea o tenga autorización para evaluar. Algunas operaciones (borrar el TPM, tomar posesión, definir índices NV) son destructivas o pueden bloquear el dispositivo. Esta habilidad está destinada a la verificación defensiva de integridad y evaluaciones autorizadas.

## Descripción general

Un Módulo de Plataforma Confiable (TPM 2.0) es una raíz de confianza de hardware que admite el **arranque medido**: cada etapa de la cadena de arranque calcula el hash ("mide") de la siguiente etapa y *extiende* esa medición en un Registro de Configuración de Plataforma (PCR) antes de ceder el control. Los PCR no pueden establecerse arbitrariamente; solo pueden extenderse (`new = hash(old || measurement)`), por lo que el valor final del PCR es un resumen a prueba de manipulaciones de todo lo que se ejecutó. El perfil de firmware TCG asigna significados específicos: el código/configuración del firmware UEFI se mide en **PCR 0–7** (PCR 7 captura específicamente la política de Secure Boot), los gestores de arranque miden el kernel en **PCR 8–9** y Linux IMA mide los ejecutables en **PCR 10**.

Importan dos verificaciones complementarias. La **validación local** lee los PCR actuales (`tpm2_pcrread`) y reproduce el registro de eventos TPM (`tpm2_eventlog` sobre `/sys/kernel/security/tpm0/binary_bios_measurements`) para confirmar que las mediciones registradas reproducen los valores de PCR en vivo, demostrando que el registro es auténtico y revelando exactamente *qué* cambió si un valor se desvía de la línea base. La **atestación remota** hace que el TPM produzca una cotización firmada (`tpm2_quote`) sobre los PCR seleccionados utilizando una Clave de Atestación (AK), con un nonce nuevo para evitar repeticiones; luego un verificador comprueba independientemente la firma y el resumen de PCR (`tpm2_checkquote`) y lo compara con un valor de referencia/esperado. Esto permite que un servidor establezca criptográficamente que una máquina remota inició un firmware y un kernel aprobados antes de conceder acceso, sellar secretos o admitirla en una red Zero Trust.

Esta habilidad proporciona el flujo de trabajo completo de `tpm2-tools` para registrar una AK, capturar y verificar cotizaciones, reproducir registros de eventos, sellar/desellar datos a una política PCR y crear una línea base de valores de referencia para la atestación de la flota.

## Cuándo utilizar

- Establecer que los endpoints/servidores iniciaron un firmware y kernel conocidos y seguros antes de conceder acceso (postura de dispositivo Zero Trust).
- Detectar manipulación de la cadena de arranque (bootkits, cambios no autorizados en firmware/kernel) mediante desviaciones de PCR respecto a una línea base.
- Verificar la integridad del arranque medido tras un incidente de Secure Boot o firmware.
- Sellar secretos (claves de disco, credenciales) a un estado de arranque medido para que solo se liberen en un arranque confiable.
- Construir o auditar un servicio de atestación remota (por ejemplo, Keylime o un verificador personalizado).

## Requisitos previos

- Un sistema con un dispositivo TPM 2.0 y el administrador de recursos:
  ```bash
  sudo apt install tpm2-tools tpm2-abrmd        # Debian/Ubuntu
  sudo dnf install tpm2-tools tpm2-abrmd        # Fedora/RHEL
  ```
- Acceso al TPM (`/dev/tpm0` / `/dev/tpmrm0`) y al registro de mediciones del kernel en `/sys/kernel/security/tpm0/binary_bios_measurements`.
- Permisos root para leer algunas entradas de sysfs y para operaciones de NV/AK.
- Para atestación remota: un host verificador y un transporte para el intercambio de cotización/nonce.

## Objetivos

- Leer e interpretar bancos de PCR y sus significados asignados por TCG.
- Verificar que el registro de eventos TPM reproduce los valores de PCR en vivo (reproducción del registro de eventos).
- Crear una Clave de Atestación y generar una cotización firmada vinculada a un nonce.
- Verificar de forma independiente la firma de la cotización y el resumen de PCR en un verificador.
- Establecer líneas base de PCR de referencia y detectar desviaciones en toda la flota.
- Opcionalmente, sellar/desellar un secreto a una política PCR de arranque medido.

## Mapeo de MITRE ATT&CK

| ID de técnica | Nombre de la técnica | Relevancia |
|---------------|----------------------|------------|
| T1542 | Arranque previo al SO | El arranque medido detecta manipulaciones previas al SO en las que se basa esta técnica. |
| T1542.001 | Arranque previo al SO: Firmware del sistema | La desviación en PCR 0–7 revela modificaciones no autorizadas del firmware. |
| T1542.003 | Arranque previo al SO: Bootkit | Las mediciones del gestor de arranque/kernel (PCR 8–10) exponen cambios de bootkits. |
| T1014 | Rootkit | Las mediciones IMA (PCR 10) y la verificación de cotizaciones sacan a la luz manipulaciones ocultas. |
| T1601.001 | Modificar imagen del sistema: Parchear imagen del sistema | La atestación frente a valores de referencia señala parches de imagen no autorizados. |

## Flujo de trabajo

### 1. Confirmar que el TPM está presente y leer sus propiedades
```bash
tpm2_getcap properties-fixed | grep -i manufacturer
tpm2_getcap pcrs                 # list supported PCR banks (sha1, sha256, ...)
```

### 2. Leer los valores actuales de PCR
PCR 7 = política de Secure Boot; PCR 0–7 = firmware; PCR 8–9 = gestor de arranque/kernel; PCR 10 = IMA.
```bash
tpm2_pcrread sha256                       # all sha256 PCRs
tpm2_pcrread sha256:0,1,2,3,4,5,6,7       # firmware + Secure Boot policy
tpm2_pcrread sha256:7                      # Secure Boot policy only
```

### 3. Reproducir el registro de eventos TPM frente a los PCR en vivo
Confirme que el registro guardado reproduce los valores actuales de PCR (comprobación de autenticidad).
```bash
tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements > eventlog.yaml
# The YAML includes a "pcrs" section with the calculated values — compare to step 2.
# Any mismatch means the event log and the live PCRs disagree (tampering or stale log).
```

### 4. Crear una clave primaria y una Clave de Atestación (AK)
La AK firma cotizaciones; su parte pública se comparte con el verificador fuera de banda.
```bash
tpm2_createprimary -C e -g sha256 -G rsa -c primary.ctx
tpm2_create -C primary.ctx -G rsa -u ak.pub -r ak.priv \
  -a 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|sign'
tpm2_load -C primary.ctx -u ak.pub -r ak.priv -c ak.ctx
tpm2_readpublic -c ak.ctx -o ak.pem -f pem      # export AK public key for the verifier
```

### 5. Producir una cotización vinculada a un nonce (lado del atestador)
El verificador proporciona un nonce aleatorio nuevo para evitar ataques de repetición.
```bash
NONCE=$(openssl rand -hex 20)
tpm2_quote -c ak.ctx -l sha256:0,1,2,3,4,5,6,7,8,9 \
  -q "$NONCE" -m quote.msg -s quote.sig -o quote.pcrs -g sha256
# Send quote.msg, quote.sig, quote.pcrs (and the nonce) to the verifier.
```

### 6. Verificar la cotización (lado del verificador)
Valide de forma independiente la firma, el nonce y el resumen de PCR con la clave pública de la AK.
```bash
tpm2_checkquote -u ak.pem -m quote.msg -s quote.sig -f quote.pcrs \
  -q "$NONCE" -g sha256
# Exit 0 + matching PCR digest == authentic, fresh, untampered quote.
```

### 7. Crear y comparar con una línea base de referencia
Compare los PCR atestados con valores conocidos y válidos capturados de una compilación de referencia confiable.
```bash
# Capture golden values on a trusted reference machine:
tpm2_pcrread sha256:0,7 > golden_pcrs.txt
# On each attested host, diff the quote's PCR section against golden_pcrs.txt.
diff <(grep -A8 'sha256' quote.pcrs) golden_pcrs.txt
```

### 8. Sellar un secreto a una política de arranque medido (opcional)
Vincule un secreto para que el TPM solo lo libere cuando los PCR coincidan con el estado confiable.
```bash
tpm2_createpolicy --policy-pcr -l sha256:7 -L pcr7.policy -f pcr7.dat
echo -n "diskkey" | tpm2_create -C primary.ctx -L pcr7.policy \
  -i - -u sealed.pub -r sealed.priv
tpm2_load -C primary.ctx -u sealed.pub -r sealed.priv -c sealed.ctx
# Unseal succeeds only while PCR 7 matches the sealed policy:
tpm2_unseal -c sealed.ctx -p pcr:sha256:7
```

### 9. Inspeccionar las mediciones de tiempo de ejecución IMA (PCR 10)
Si IMA está habilitado, la lista de mediciones de tiempo de ejecución extiende PCR 10.
```bash
tpm2_pcrread sha256:10
head -20 /sys/kernel/security/ima/ascii_runtime_measurements
```

### 10. Ejecutar el asistente de atestación incluido
`agent.py` lee los PCR, reproduce el registro de eventos, opcionalmente produce y verifica una cotización y compara con una línea base.
```bash
sudo python scripts/agent.py --pcrs 0,1,2,3,4,5,6,7 --baseline golden_pcrs.json --output attest.json
```

## Herramientas y recursos

| Herramienta | Propósito | Fuente |
|-------------|-----------|--------|
| tpm2-tools | CLI para todas las operaciones TPM 2.0 | https://github.com/tpm2-software/tpm2-tools |
| tpm2-tss | Pila TSS2 sobre la que se construyen las herramientas | https://github.com/tpm2-software/tpm2-tss |
| Keylime | Marco escalable de atestación remota | https://github.com/keylime/keylime |
| TCG PC Client Platform Firmware Profile | Especificación de uso de PCR | https://trustedcomputinggroup.org/ |
| Linux IMA docs | Arquitectura de medición de integridad | https://sourceforge.net/p/linux-ima/wiki/Home/ |
| RFC 9683 | Verificación remota de integridad de dispositivos TPM | https://datatracker.ietf.org/doc/html/rfc9683 |

## Criterios de validación

- [ ] Presencia de TPM 2.0 y bancos de PCR admitidos confirmados.
- [ ] Valores actuales de PCR leídos para firmware y política de Secure Boot.
- [ ] Registro de eventos reproducido y confirmado que coincide con los valores de PCR en vivo.
- [ ] Clave de Atestación creada y su clave pública exportada al verificador.
- [ ] Cotización vinculada a un nonce producida y verificada independientemente con `tpm2_checkquote`.
- [ ] PCR atestados comparados con una línea base de referencia; desviaciones señaladas.
- [ ] (Opcional) Secreto sellado/desellado correctamente frente a una política PCR.
- [ ] Mediciones de tiempo de ejecución IMA revisadas cuando estén habilitadas.
- [ ] Resultados documentados por host con estado aprobado/fallido y evidencia de cualquier desviación.

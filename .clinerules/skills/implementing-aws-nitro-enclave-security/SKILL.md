---
name: implementing-aws-nitro-enclave-security
description: 'Construye entornos de computación confidencial AWS Nitro Enclave usando nitro-cli
  para crear imágenes de enclave, configurar políticas KMS basadas en atestación con claves de
  condición PCR, validar documentos de atestación contra la raíz PKI de Nitro y configurar
  tuberías vsock/kmstool-enclave-cli para procesar PII, claves y registros de salud. Úsalo para
  configuración de Nitro Enclave, validación de atestación o limitación de KMS a un hash de imagen de enclave.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- AWS-Nitro-Enclaves
- confidential-computing
- attestation
- KMS
- enclave-isolation
- vsock
- PCR
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1078.004
- T1530
- T1537
- T1580
- T0816
---
# Implementación de Seguridad con AWS Nitro Enclave

## Cuándo Usar

- Procesamiento de datos sensibles (PII, PHI, registros financieros, secretos criptográficos) que deben aislarse de los operadores y administradores de la instancia EC2
- Construcción de canalizaciones de computación confidencial donde ni siquiera el acceso a nivel de root en la instancia padre puede leer la memoria o el estado del enclave
- Implementación de flujos de trabajo de atestación criptográfica que vinculan los derechos de descifrado de KMS a un hash específico y verificado de la imagen del enclave
- Despliegue de entornos de computación multipartita donde dos o más enclaves se autentican entre sí mediante atestación antes de intercambiar datos
- Endurecimiento de cargas de trabajo existentes que actualmente descifran secretos en la instancia padre migrando el descifrado dentro de un límite de enclave

**No usar** cuando la carga de trabajo no maneje datos sensibles que requieran aislamiento a nivel de hardware, cuando el tipo de instancia no admita Nitro Enclaves (requiere instancias basadas en Nitro con al menos 4 vCPU) o cuando las restricciones de latencia hagan inaceptable la sobrecarga de comunicación vsock.

## Prerrequisitos

- Una cuenta de AWS con permisos para iniciar instancias EC2 compatibles con Nitro (m5.xlarge o superior, familias C5, R5, M6i)
- AWS CLI v2 y el conjunto de herramientas `nitro-cli` instalados en la instancia EC2 padre (Amazon Linux 2 o AL2023)
- Docker instalado en la instancia padre para compilar archivos de imagen de enclave (EIF)
- Una clave simétrica de AWS KMS con permisos de política de claves para el rol de IAM del enclave
- El SDK `aws-nitro-enclaves-sdk-c` o `aws-encryption-sdk` de Python para operaciones KMS del lado del enclave
- El servicio asignador de Nitro Enclaves configurado con suficiente memoria y vCPU en `/etc/nitro_enclaves/allocator.yaml`

## Flujo de Trabajo

### Paso 1: Configurar el Entorno de Nitro Enclaves

Prepara la instancia EC2 padre para admitir el inicio de enclaves:

- **Instalar la CLI de Nitro Enclaves**: En Amazon Linux 2, instala las herramientas y el asignador:
  ```bash
  sudo amazon-linux-extras install aws-nitro-enclaves-cli
  sudo yum install aws-nitro-enclaves-cli-devel -y
  sudo systemctl enable --now nitro-enclaves-allocator.service
  sudo systemctl enable --now docker
  sudo usermod -aG ne ec2-user
  sudo usermod -aG docker ec2-user
  ```
- **Configurar la asignación de memoria y CPU**: Edita `/etc/nitro_enclaves/allocator.yaml` para reservar recursos para el enclave. El enclave requiere memoria dedicada tomada de la instancia padre:
  ```yaml
  ---
  memory_mib: 4096
  cpu_count: 2
  ```
  Reinicia el asignador: `sudo systemctl restart nitro-enclaves-allocator.service`
- **Verificar la configuración**: Ejecuta `nitro-cli describe-enclaves` para confirmar que la CLI puede comunicarse con el hipervisor Nitro. Un arreglo JSON vacío `[]` indica que no hay enclaves en ejecución y que la configuración es correcta.

### Paso 2: Compilar el Archivo de Imagen de Enclave (EIF)

Empaqueta la carga de trabajo sensible en una imagen de enclave firmada:

- **Crear el Dockerfile de la aplicación**: El enclave ejecuta un entorno Linux mínimo. La aplicación se comunica exclusivamente mediante vsock:
  ```dockerfile
  FROM amazonlinux:2

  RUN yum install -y python3 python3-pip && \
      pip3 install boto3 cbor2 cryptography requests

  COPY enclave_app.py /app/enclave_app.py

  WORKDIR /app
  CMD ["python3", "enclave_app.py"]
  ```
- **Compilar el EIF con nitro-cli**: Convierte la imagen Docker en un archivo de imagen de enclave, capturando las mediciones PCR:
  ```bash
  docker build -t enclave-app:latest .
  nitro-cli build-enclave \
    --docker-uri enclave-app:latest \
    --output-file enclave-app.eif
  ```
  La salida contiene tres valores PCR críticos:
  - **PCR0**: Hash SHA-384 del archivo de imagen del enclave (el resumen completo de la imagen)
  - **PCR1**: Hash SHA-384 del kernel Linux y del proceso de arranque
  - **PCR2**: Hash SHA-384 del código de la aplicación
  Registra estos valores; se utilizan en las políticas de claves de KMS para el control de acceso basado en atestación.

- **Compilar un EIF firmado** (recomendado para producción): Genera un certificado de firma y úsalo para producir PCR8:
  ```bash
  openssl ecparam -name secp384r1 -genkey -noout -out enclave_key.pem
  openssl req -new -key enclave_key.pem -sha384 \
    -nodes -subj "/CN=Enclave Signer" -out enclave_csr.pem
  openssl x509 -req -days 365 -in enclave_csr.pem \
    -signkey enclave_key.pem -sha384 -out enclave_cert.pem

  nitro-cli build-enclave \
    --docker-uri enclave-app:latest \
    --output-file enclave-app.eif \
    --private-key enclave_key.pem \
    --signing-certificate enclave_cert.pem
  ```
  PCR8 (el hash del certificado de firma) permite políticas de KMS que confían en cualquier imagen firmada por un certificado específico, posibilitando actualizaciones de imagen sin cambiar la política.

### Paso 3: Configurar Políticas de Claves KMS Basadas en Atestación

Crea una política de claves KMS que restrinja el descifrado a un enclave verificado:

- **Política usando PCR0 (hash de imagen)**: Esto bloquea la clave a una compilación específica del enclave. Cualquier cambio de código produce un nuevo PCR0, lo que requiere actualizar la política:
  ```json
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Sid": "AllowEnclaveDecrypt",
        "Effect": "Allow",
        "Principal": {
          "AWS": "arn:aws:iam::111122223333:role/EnclaveParentRole"
        },
        "Action": [
          "kms:Decrypt",
          "kms:GenerateDataKey"
        ],
        "Resource": "*",
        "Condition": {
          "StringEqualsIgnoreCase": {
            "kms:RecipientAttestation:ImageSha384": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
          }
        }
      }
    ]
  }
  ```
- **Política usando PCR8 (certificado de firma)**: Confía en cualquier enclave firmado con un certificado específico, permitiendo rotar imágenes sin cambiar la política:
  ```json
  {
    "Condition": {
      "StringEqualsIgnoreCase": {
        "kms:RecipientAttestation:PCR8": "ab3456789012345678901234567890123456789012345678901234567890123456789012345678901234567890abcdef"
      }
    }
  }
  ```
- **Política multi-PCR para defensa en profundidad**: Combina PCR0 (imagen) y PCR1 (kernel) para garantizar que tanto la aplicación como el entorno de arranque coincidan con los valores esperados:
  ```json
  {
    "Condition": {
      "StringEqualsIgnoreCase": {
        "kms:RecipientAttestation:PCR0": "<pcr0-hex>",
        "kms:RecipientAttestation:PCR1": "<pcr1-hex>"
      }
    }
  }
  ```
- **Política de rol IAM**: El rol IAM de la instancia padre debe tener permiso `kms:Decrypt`, pero la condición en la política de claves de KMS asegura que el descifrado real solo tenga éxito cuando la solicitud se origine desde un enclave válido con el documento de atestación correcto adjunto.

### Paso 4: Implementar Comunicación Segura por Vsock

Establece el canal de comunicación entre la instancia padre y el enclave:

- **Arquitectura vsock**: La única forma en que un enclave se comunica con el mundo exterior es a través de un vsock (socket virtual). Vsock usa un CID (Context Identifier) y un número de puerto. El CID de la instancia padre es siempre `3`, y el CID del enclave se asigna al iniciarlo.
- **Servidor proxy del lado padre**: La instancia padre ejecuta un proxy que reenvía llamadas a la API de KMS desde el enclave a través de vsock hacia el endpoint de AWS KMS:
  ```python
  import socket
  import json
  import boto3

  VSOCK_CID = 3  # Parent CID
  VSOCK_PORT = 5000

  def start_proxy():
      sock = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
      sock.bind((VSOCK_CID, VSOCK_PORT))
      sock.listen(5)

      kms_client = boto3.client('kms', region_name='us-east-1')

      while True:
          conn, addr = sock.accept()
          data = conn.recv(65536)
          request = json.loads(data.decode())

          if request['action'] == 'decrypt':
              response = kms_client.decrypt(
                  CiphertextBlob=bytes.fromhex(request['ciphertext']),
                  Recipient={
                      'KeyEncryptionAlgorithm': 'RSAES_OAEP_SHA_256',
                      'AttestationDocument': bytes.fromhex(request['attestation_doc'])
                  }
              )
              conn.sendall(json.dumps({
                  'ciphertext_for_recipient': response['CiphertextForRecipient'].hex()
              }).encode())
          conn.close()
  ```
- **Cliente del lado del enclave**: La aplicación del enclave solicita un documento de atestación al dispositivo Nitro Security Module (NSM) en `/dev/nsm`, lo adjunta a las solicitudes de descifrado de KMS y recibe los datos cifrados con la clave pública efímera del enclave:
  ```python
  import socket
  import json
  from cryptography.hazmat.primitives.asymmetric import rsa, padding
  from cryptography.hazmat.primitives import hashes, serialization

  PARENT_CID = 3
  VSOCK_PORT = 5000

  def get_attestation_document(public_key_der):
      """Request attestation document from NSM device."""
      # Uses the aws-nitro-enclaves-nsm-api
      # NSM provides: module_id, digest (SHA384), timestamp, PCRs,
      # certificate (from Nitro PKI), cabundle, public_key, user_data, nonce
      import nsm_util
      nsm_fd = nsm_util.nsm_lib_init()
      attestation_doc = nsm_util.nsm_get_attestation_doc(
          nsm_fd,
          public_key=public_key_der,
          user_data=None,
          nonce=None
      )
      return attestation_doc

  def decrypt_via_parent(ciphertext_hex):
      """Send decrypt request through vsock to parent proxy."""
      private_key = rsa.generate_private_key(
          public_exponent=65537, key_size=2048
      )
      public_key_der = private_key.public_key().public_bytes(
          serialization.Encoding.DER,
          serialization.PublicFormat.SubjectPublicKeyInfo
      )

      attestation_doc = get_attestation_document(public_key_der)

      sock = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
      sock.connect((PARENT_CID, VSOCK_PORT))
      sock.sendall(json.dumps({
          'action': 'decrypt',
          'ciphertext': ciphertext_hex,
          'attestation_doc': attestation_doc.hex()
      }).encode())

      response = json.loads(sock.recv(65536).decode())
      sock.close()

      # KMS encrypted the plaintext to the enclave's public key
      # Only the enclave's private key can decrypt it
      ciphertext_for_recipient = bytes.fromhex(
          response['ciphertext_for_recipient']
      )
      plaintext = private_key.decrypt(
          ciphertext_for_recipient,
          padding.OAEP(
              mgf=padding.MGF1(algorithm=hashes.SHA256()),
              algorithm=hashes.SHA256(),
              label=None
          )
      )
      return plaintext
  ```

### Paso 5: Validar Documentos de Atestación

Verifica los documentos de atestación de los enclaves para establecer confianza:

- **Estructura del documento de atestación**: El documento está codificado en CBOR y firmado con COSE (COSE_Sign1). Contiene:
  - `module_id`: Identificador del módulo NSM
  - `digest`: Algoritmo de hash (SHA-384)
  - `timestamp`: Milisegundos de época Unix en que se creó el documento
  - `pcrs`: Mapa de índice PCR a valor de medición (PCR0-PCR15)
  - `certificate`: Certificado x509 del NSM, firmado por la PKI de Nitro
  - `cabundle`: Cadena de certificados desde el certificado NSM hasta la CA raíz de AWS Nitro
  - `public_key`: Clave pública efímera del enclave (proporcionada al solicitar la atestación)
  - `user_data`: Datos opcionales definidos por la aplicación (hasta 512 bytes)
  - `nonce`: Nonce opcional para verificar frescura

- **Pasos de validación**:
  1. Decodifica la estructura COSE_Sign1 y extrae la carga útil y el certificado
  2. Verifica la firma COSE usando la clave pública del certificado incrustado
  3. Valida la cadena de certificados desde el certificado NSM a través del CA bundle hasta el certificado raíz PKI de AWS Nitro Attestation (disponible en `https://aws-nitro-enclaves.amazonaws.com/AWS_NitroEnclaves_Root-G1.zip`)
  4. Comprueba que el certificado de la CA raíz coincida con la raíz esperada de AWS: CN `aws.nitro-enclaves`
  5. Verifica que ningún certificado de la cadena haya expirado en la marca de tiempo del documento
  6. Compara los valores PCR0, PCR1 y PCR2 con las mediciones esperadas de la salida de compilación del enclave
  7. Si se proporcionó un nonce, verifica que coincida para prevenir ataques de repetición

- **Código de validación de atestación**:
  ```python
  import cbor2
  from cose import CoseMessage
  from cryptography import x509
  from cryptography.x509.oid import NameOID

  def validate_attestation(attestation_bytes, expected_pcrs, expected_nonce=None):
      cose_msg = CoseMessage.decode(attestation_bytes)
      payload = cbor2.loads(cose_msg.payload)

      # Verify certificate chain
      cert = x509.load_der_x509_certificate(payload['certificate'])
      cabundle = [x509.load_der_x509_certificate(c) for c in payload['cabundle']]

      # Check root CA is AWS Nitro
      root = cabundle[-1]
      cn = root.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
      assert cn == 'aws.nitro-enclaves', f'Unexpected root CA: {cn}'

      # Verify PCR measurements
      pcrs = payload['pcrs']
      for idx, expected_value in expected_pcrs.items():
          actual = pcrs.get(idx, b'').hex()
          assert actual == expected_value, f'PCR{idx} mismatch: {actual}'

      # Verify nonce freshness
      if expected_nonce:
          assert payload.get('nonce') == expected_nonce, 'Nonce mismatch'

      return payload
  ```

### Paso 6: Iniciar y Monitorear el Enclave

Ejecuta el enclave e implementa el monitoreo operativo:

- **Iniciar el enclave**:
  ```bash
  nitro-cli run-enclave \
    --eif-path enclave-app.eif \
    --cpu-count 2 \
    --memory 4096 \
    --enclave-cid 16 \
    --debug-mode
  ```
  Nota: `--debug-mode` habilita la consola del enclave para desarrollo. Elimínalo en producción, ya que permite leer la salida del enclave, lo que rompe la garantía de aislamiento.

- **Verificar el estado del enclave**:
  ```bash
  nitro-cli describe-enclaves
  ```
  La salida esperada incluye `"State": "RUNNING"`, el `EnclaveCID` asignado, memoria, cantidad de CPU y banderas del enclave.

- **Leer la consola del enclave** (solo modo debug):
  ```bash
  nitro-cli console --enclave-id <enclave-id>
  ```

- **Terminar el enclave**:
  ```bash
  nitro-cli terminate-enclave --enclave-id <enclave-id>
  ```

- **Monitoreo en CloudWatch**: Configura la instancia padre para informar métricas de salud del enclave. Dado que el enclave no tiene acceso a red, las comprobaciones de salud deben pasar por el proxy vsock:
  ```python
  # Parent-side health check over vsock
  def check_enclave_health(enclave_cid, port=5001):
      try:
          sock = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
          sock.settimeout(5)
          sock.connect((enclave_cid, port))
          sock.sendall(b'HEALTH_CHECK')
          response = sock.recv(1024)
          sock.close()
          return response == b'OK'
      except (socket.timeout, ConnectionRefusedError):
          return False
  ```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Nitro Enclave** | Una máquina virtual aislada creada por el Nitro Hypervisor en una instancia EC2 basada en Nitro sin almacenamiento persistente, sin acceso a red y sin acceso interactivo, ni siquiera desde el usuario root de la instancia padre |
| **Attestation Document** | Un documento codificado en CBOR y firmado con COSE generado por el Nitro Security Module que contiene mediciones PCR, una cadena de certificados hasta la CA raíz de AWS Nitro y datos opcionales proporcionados por el usuario |
| **PCR (Platform Configuration Register)** | Mediciones de hash SHA-384 que identifican de forma única la imagen del enclave (PCR0), kernel/arranque (PCR1), aplicación (PCR2), rol IAM (PCR4), ID de instancia (PCR3) y certificado de firma (PCR8) |
| **Vsock** | Un socket virtual que proporciona el único canal de comunicación entre una instancia EC2 padre y su enclave, mediante direccionamiento por CID (Context Identifier) y puerto |
| **EIF (Enclave Image File)** | La imagen empaquetada del enclave compilada por nitro-cli a partir de una imagen Docker, que contiene el kernel, ramdisk y aplicación, generando mediciones PCR en tiempo de compilación |
| **Nitro Security Module (NSM)** | Un dispositivo Linux personalizado (`/dev/nsm`) dentro del enclave que proporciona generación de documentos de atestación y generación de números aleatorios por hardware |
| **COSE_Sign1** | Estructura de firma única CBOR Object Signing and Encryption utilizada para firmar el documento de atestación con la clave privada del NSM |
| **kms:RecipientAttestation** | Prefijo de clave de condición de AWS KMS que permite a las políticas de claves exigir que las operaciones de descifrado/generación solo tengan éxito cuando se presenta un documento de atestación válido con valores PCR coincidentes |

## Herramientas y Sistemas

- **nitro-cli**: Herramienta CLI de AWS para compilar archivos de imagen de enclave, iniciar/terminar enclaves y leer la salida de la consola del enclave
- **AWS KMS**: Servicio de administración de claves que admite de forma nativa claves de condición basadas en atestación para Nitro Enclaves, cifrando las respuestas con la clave pública efímera del enclave
- **aws-nitro-enclaves-sdk-c**: SDK en C para operaciones KMS del lado del enclave que gestiona la generación de documentos de atestación y la comunicación por proxy vsock
- **kmstool-enclave-cli**: Herramienta CLI precompilada (del SDK) que se ejecuta dentro del enclave para realizar operaciones KMS Decrypt y GenerateRandom con atestación
- **Nitro Enclaves ACM**: Integración con AWS Certificate Manager que aprovisiona certificados TLS dentro de enclaves para establecer endpoints HTTPS
- **CloudTrail**: Registra llamadas a la API de KMS incluidas las operaciones `Decrypt` y `GenerateDataKey` con parámetros `Recipient`, lo que permite auditar las operaciones criptográficas originadas en el enclave

## Escenarios Comunes

### Escenario: Implementación de un Servicio de Tokenización de PII en un Nitro Enclave

**Contexto**: Una empresa SaaS del sector salud procesa registros de pacientes que contienen PHI. Las regulaciones exigen que el descifrado y la tokenización de PHI nunca ocurran en una instancia accesible para los operadores. La empresa despliega un Nitro Enclave que recibe registros de pacientes cifrados, los descifra dentro del enclave usando KMS con atestación, tokeniza los campos PII y devuelve únicamente los registros tokenizados a través de vsock.

**Enfoque**:
1. Compila la aplicación de tokenización en una imagen Docker que contenga la lógica de tokenización, el binario `kmstool-enclave-cli` y un servidor vsock que acepte registros cifrados
2. Compila el EIF con `nitro-cli build-enclave` y registra PCR0, PCR1 y PCR2 de la salida de compilación
3. Crea una clave KMS con una política de claves que incluya una condición `kms:RecipientAttestation:ImageSha384` que coincida con PCR0, permitiendo solo a esta compilación específica del enclave descifrar registros de pacientes
4. Despliega la instancia padre con un rol IAM que tenga `kms:Decrypt` sobre la clave, pero la condición de KMS garantiza que el descifrado solo tenga éxito dentro del enclave atestado
5. La aplicación padre recibe registros de pacientes cifrados por HTTPS, los pasa al enclave por el puerto vsock 5000 y recibe de vuelta los registros tokenizados
6. El enclave solicita un documento de atestación al NSM, lo adjunta a la llamada KMS Decrypt, recibe el texto plano cifrado con su clave RSA efímera, descifra localmente, tokeniza PII (SSN, DOB, name) y devuelve `{ssn: "tok_a8f3...", dob: "tok_b2e1...", name: "tok_c9d4..."}`
7. Los registros de CloudTrail muestran llamadas `Decrypt` con parámetros `RecipientAttestation`, confirmando que todo el descifrado ocurre dentro del límite del enclave

**Errores comunes**:
- Ejecutar el enclave en modo debug en producción, lo que permite el acceso a la consola y rompe la garantía de confidencialidad exigida por los reguladores
- Configurar la política de claves de KMS para usar solo el rol IAM sin condiciones de atestación, lo que permite a la instancia padre descifrar directamente sin el enclave
- No reservar suficiente memoria en `allocator.yaml`, haciendo que el enclave falle al iniciarse con un error opaco de "resource not available"
- No implementar el enmarcado de mensajes vsock, lo que provoca que registros grandes se trunquen en el límite del búfer de socket de 64KB
- Olvidar que PCR0 cambia con cada recompilación de código, requiriendo actualizar la política de KMS en cada despliegue; usa PCR8 (certificado de firma) en producción para desacoplar las compilaciones de las actualizaciones de política

## Formato de Salida

```
## Nitro Enclave Security Assessment

**Enclave Image**: enclave-tokenizer.eif
**Build Date**: 2026-03-19T14:30:00Z
**Instance Type**: m5.2xlarge
**Allocated Resources**: 2 vCPUs, 4096 MiB memory

### PCR Measurements
| PCR | Value | Bound in KMS Policy |
|-----|-------|---------------------|
| PCR0 (Image) | a1b2c3d4e5f6... | Yes |
| PCR1 (Kernel) | f6e5d4c3b2a1... | Yes |
| PCR2 (Application) | 1a2b3c4d5e6f... | No |
| PCR8 (Signing Cert) | 9f8e7d6c5b4a... | Yes (production) |

### KMS Key Policy Verification
- Key ARN: arn:aws:kms:us-east-1:111122223333:key/mrk-abc123
- Attestation condition: kms:RecipientAttestation:ImageSha384 = PCR0
- Signing cert condition: kms:RecipientAttestation:PCR8 = <cert-hash>
- Parent role: arn:aws:iam::111122223333:role/EnclaveParentRole
- Direct decrypt from parent: BLOCKED (attestation required)
- Decrypt from verified enclave: ALLOWED

### Security Posture
- [PASS] Debug mode disabled in production launch command
- [PASS] Vsock is the only communication channel (no network interface)
- [PASS] Attestation document nonce verification implemented
- [PASS] Certificate chain validates to AWS Nitro root CA
- [WARN] PCR0 used in policy; consider PCR8 for deployment flexibility
- [FAIL] Health check endpoint does not verify enclave attestation freshness
```

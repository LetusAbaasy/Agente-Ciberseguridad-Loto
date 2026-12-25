---
name: implementando-aprovisionamiento-scim-con-okta
description: Implementa aprovisionamiento y desaprovisionamiento automatizado del ciclo de vida de usuarios
  mediante el protocolo SCIM 2.0 con Okta como proveedor de identidad. Úsalo al automatizar la creación de cuentas,
  sincronización de atributos o desactivación en aplicaciones posteriores mediante la integración SCIM de Okta,
  o al solucionar fallos de aprovisionamiento SCIM.
domain: cybersecurity
subdomain: identity-access-management
tags:
- scim
- okta
- provisioning
- identity-management
- automation
- sso
- lifecycle-management
nist_csf:
- PR.AA-01
- PR.AA-02
- PR.AA-05
- PR.AA-06
mitre_attack:
- T1078
- T1110
- T1556
- T1098
mitre_f3:
  tactics:
  - initial-access
  - positioning
  - resource-development
  techniques:
  - id: T1586
    name: Compromise Accounts
    tactic: resource-development
    source: attack
  - id: F1005.002
    name: 'Account Manipulation: Add Authorized User'
    tactic: positioning
    source: f3
  - id: F1005.004
    name: 'Account Manipulation: Change Account Details'
    tactic: positioning
    source: f3
  - id: F1042
    name: Reactivate Account
    tactic: positioning
    source: f3
  - id: F1006.002
    name: 'Account Takeover: Exposed Login Credential'
    tactic: initial-access
    source: f3
---


# Implementación de aprovisionamiento SCIM con Okta

## Descripción general

SCIM (System for Cross-domain Identity Management) es un protocolo estándar abierto (RFC 7644) que automatiza el intercambio de información de identidad de usuarios entre proveedores de identidad como Okta y proveedores de servicios. Esta habilidad cubre la creación de un endpoint de API compatible con SCIM 2.0 y su integración con Okta para la gestión automatizada del ciclo de vida de usuarios, incluyendo aprovisionamiento, desaprovisionamiento, actualizaciones de perfil y gestión de grupos.


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de aprovisionamiento SCIM con Okta en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Inquilino de Okta con acceso de administrador (Developer o Production)
- Aplicación con API REST capaz de gestionar usuarios
- Endpoint protegido con TLS (HTTPS obligatorio)
- Token de API de Okta o credenciales de cliente OAuth 2.0
- Python 3.9+ con Flask o FastAPI

## Conceptos principales

### Protocolo SCIM 2.0

SCIM define un esquema estándar para representar usuarios y grupos mediante JSON, con una API RESTful para operaciones CRUD:

| Operación | Método HTTP | Endpoint | Descripción |
|-----------|-------------|----------|-------------|
| Crear usuario | POST | `/scim/v2/Users` | Aprovisiona una nueva cuenta de usuario |
| Leer usuario | GET | `/scim/v2/Users/{id}` | Recupera los detalles del usuario |
| Actualizar usuario | PUT/PATCH | `/scim/v2/Users/{id}` | Modifica los atributos del usuario |
| Eliminar usuario | DELETE | `/scim/v2/Users/{id}` | Elimina la cuenta de usuario |
| Listar usuarios | GET | `/scim/v2/Users` | Lista usuarios con filtrado |
| Crear grupo | POST | `/scim/v2/Groups` | Crea un grupo |
| Gestionar grupo | PATCH | `/scim/v2/Groups/{id}` | Agrega o elimina miembros del grupo |

### Arquitectura de integración SCIM con Okta

```
Okta (IdP) ──SCIM 2.0 over HTTPS──> SCIM Server ──> Application Database
     │                                     │
     ├── User Assignment                   ├── Create/Update User
     ├── User Unassignment                 ├── Deactivate User
     ├── Profile Push                      ├── Sync Attributes
     └── Group Push                        └── Manage Groups
```

### Endpoints SCIM obligatorios

1. **ServiceProviderConfig** (`/scim/v2/ServiceProviderConfig`): Anuncia las capacidades SCIM
2. **ResourceTypes** (`/scim/v2/ResourceTypes`): Describe los tipos de recursos admitidos
3. **Schemas** (`/scim/v2/Schemas`): Publica las definiciones del esquema SCIM
4. **Users** (`/scim/v2/Users`): Operaciones del ciclo de vida de usuarios
5. **Groups** (`/scim/v2/Groups`): Operaciones de gestión de grupos

## Flujo de trabajo

### Paso 1: Construir el servidor API SCIM 2.0

Crea un servidor SCIM basado en Flask que implemente los endpoints principales. El servidor debe gestionar:

- **CRUD de usuarios**: Crear, leer, actualizar, eliminar y listar usuarios
- **Filtrado**: Admitir el filtro `eq` en `userName` (requerido por Okta)
- **Paginación**: Devolver `startIndex`, `itemsPerPage` y `totalResults`
- **Autenticación**: Validación de token Bearer en todos los endpoints

```python
from flask import Flask, request, jsonify
import uuid
from datetime import datetime

app = Flask(__name__)

# Bearer token for Okta authentication
SCIM_BEARER_TOKEN = "your-secure-token-here"

def require_auth(f):
    def wrapper(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer ") or auth[7:] != SCIM_BEARER_TOKEN:
            return jsonify({"detail": "Unauthorized"}), 401
        return f(*args, **kwargs)
    wrapper.__name__ = f.__name__
    return wrapper

@app.route("/scim/v2/Users", methods=["POST"])
@require_auth
def create_user():
    data = request.json
    user_id = str(uuid.uuid4())
    user = {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "id": user_id,
        "userName": data.get("userName"),
        "name": data.get("name", {}),
        "emails": data.get("emails", []),
        "active": True,
        "meta": {
            "resourceType": "User",
            "created": datetime.utcnow().isoformat() + "Z",
            "lastModified": datetime.utcnow().isoformat() + "Z",
            "location": f"/scim/v2/Users/{user_id}"
        }
    }
    # Persist user to database
    return jsonify(user), 201

@app.route("/scim/v2/Users", methods=["GET"])
@require_auth
def list_users():
    filter_param = request.args.get("filter", "")
    start_index = int(request.args.get("startIndex", 1))
    count = int(request.args.get("count", 100))
    # Parse filter: userName eq "john@example.com"
    # Query database with filter
    return jsonify({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": 0,
        "startIndex": start_index,
        "itemsPerPage": count,
        "Resources": []
    })
```

### Paso 2: Configurar la aplicación en Okta

1. **Crear integración de aplicación SCIM**:
   - Ve a Okta Admin Console > Applications > Create App Integration
   - Selecciona SWA o SAML 2.0 como método de inicio de sesión
   - En la pestaña General, selecciona SCIM para Provisioning

2. **Configurar la conexión SCIM**:
   - URL base del conector SCIM: `https://your-app.com/scim/v2`
   - Campo identificador único: `userName`
   - Acciones de aprovisionamiento compatibles: Push New Users, Push Profile Updates, Push Groups
   - Modo de autenticación: HTTP Header (Bearer Token)

3. **Habilitar funciones de aprovisionamiento**:
   - En "To App": Create Users, Update User Attributes, Deactivate Users
   - Configura las asignaciones de atributos entre el perfil de Okta y el esquema SCIM

### Paso 3: Mapear atributos

Mapea los atributos del perfil de usuario de Okta al esquema SCIM:

| Atributo de Okta | Atributo SCIM | Dirección |
|---------------|----------------|-----------|
| `login` | `userName` | Okta -> App |
| `firstName` | `name.givenName` | Okta -> App |
| `lastName` | `name.familyName` | Okta -> App |
| `email` | `emails[type eq "work"].value` | Okta -> App |
| `department` | `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department` | Okta -> App |

### Paso 4: Implementar manejo de errores

SCIM especifica un formato estándar para respuestas de error:

```json
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
  "detail": "User already exists",
  "status": "409",
  "scimType": "uniqueness"
}
```

Códigos de error comunes: `400` (Bad Request), `401` (Unauthorized), `404` (Not Found), `409` (Conflict), `500` (Internal Server Error).

### Paso 5: Probar con Runscope/Okta SCIM Validator

Okta ofrece una suite automatizada de pruebas SCIM (mediante Runscope/BlazeMeter) que valida tu implementación SCIM frente a todas las operaciones requeridas:

1. Importa la suite de pruebas SCIM 2.0 de Okta desde el portal de envío OIN
2. Configura la URL base y el token de autenticación
3. Ejecuta la suite completa cubriendo CRUD de usuarios, filtrado y paginación
4. Corrige cualquier prueba fallida antes de enviarla a OIN

## Lista de verificación de validación

- [ ] Servidor SCIM accesible por HTTPS con certificado TLS válido
- [ ] Autenticación mediante token Bearer aplicada en todos los endpoints
- [ ] La creación de usuario devuelve `201` con la representación completa del usuario
- [ ] La búsqueda de usuarios mediante el filtro `userName eq "..."` funciona correctamente
- [ ] Los parámetros de paginación (`startIndex`, `count`) se gestionan correctamente
- [ ] La desactivación de usuario establece `active: false` (no eliminación física)
- [ ] Las operaciones PATCH admiten `add`, `replace` y `remove`
- [ ] Group Push crea y gestiona las membresías de grupos
- [ ] La suite de validación SCIM de Okta aprueba todas las pruebas
- [ ] Las respuestas de error cumplen con el esquema de error de SCIM

## Referencias

- [Protocolo SCIM 2.0 RFC 7644](https://tools.ietf.org/html/rfc7644)
- [Guía de desarrollador SCIM de Okta](https://developer.okta.com/docs/guides/scim-provisioning-integration-overview/main/)
- [Construir un servicio API SCIM - Okta](https://developer.okta.com/docs/guides/scim-provisioning-integration-prepare/main/)
- [Esquema principal SCIM RFC 7643](https://tools.ietf.org/html/rfc7643)
---
name: analisis-de-abuso-de-acl-en-active-directory
description: Detectar configuraciones peligrosas de ACL en Active Directory utilizando ldap3 para identificar rutas de abuso como GenericAll, WriteDACL y WriteOwner
domain: ciberseguridad
subdomain: seguridad-de-identidad
tags:
- active-directory
- abuso-de-acl
- ldap
- escalacion-de-privilegios
nist_csf:
- PR.AA-01
- PR.AA-05
- PR.AA-06
mitre_attack:
- T1098
- T1098.007
- T1484.001
- T1222.001
- T1078.002
---


# Análisis del abuso de ACL en Active Directory

## Descripción general

Las listas de control de acceso (ACL) de Active Directory definen permisos en objetos AD a través de listas de control de acceso discrecional (DACL) que contienen entradas de control de acceso (ACE). Las ACE mal configuradas pueden otorgar permisos peligrosos a usuarios sin privilegios, como GenericAll (control total), WriteDACL (modificar permisos), WriteOwner (tomar propiedad) y GenericWrite (modificar atributos) en objetos confidenciales como grupos de administradores de dominio, controladores de dominio o GPO.

Esta habilidad utiliza la biblioteca Python ldap3 para conectarse a un controlador de dominio, consultar objetos con su atributo nTSecurityDescriptor, analizar el descriptor de seguridad binario en formato SDDL (lenguaje de definición de descriptor de seguridad) e identificar ACE que otorgan permisos peligrosos a directores no administrativos. Estas configuraciones erróneas son la base de las rutas de ataque basadas en ACL- descubiertas por herramientas como BloodHound.

## Cuándo utilizar

- Al investigar incidentes de seguridad que requieren analizar el abuso de ACL del directorio activo
- Al crear reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas de SOC necesitan procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos previos

- Python 3.9 o posterior con biblioteca ldap3 (` pip install ldap3 `)
- Credenciales de usuario de dominio con acceso de lectura a objetos AD
- Conectividad de red al controlador de dominio en el puerto 389 (LDAP) o 636 (LDAPS)
- Comprensión del modelo de seguridad de Active Directory y el formato SDDL.

## Pasos

1. **Conectarse al controlador de dominio**: Establezca una conexión LDAP usando ldap3 con NTLM o autenticación simple. Utilice LDAPS (puerto 636) para conexiones cifradas en producción.

2. **Consultar objetos de destino**: busque objetos en la unidad organizativa de destino o en todo el dominio, incluidos usuarios, grupos, computadoras y unidades organizativas. Solicite los atributos ` nTSecurityDescriptor `, ` distinguishedName `, ` objectClass ` y ` sAMAccountName `.

3. **Analizar descriptores de seguridad**: convierta el nTSecurityDescriptor binario en su representación de cadena SDDL. Analice cada ACE en DACL para extraer el administrador de confianza SID, la máscara de acceso y el tipo de ACE (permitir/denegar).

4. **Resolver SID para entidades principales**: asigne identificadores de seguridad (SID) a nombres de cuentas legibles por humanos mediante búsquedas LDAP en el dominio. Identifique SID conocidos para grupos integrados.

5. **Compruebe si hay permisos peligrosos**: compare la máscara de acceso de cada ACE con máscaras de bits de permisos peligrosos: GenericAll (0x10000000), WriteDACL (0x00040000), WriteOwner (0x00080000), GenericWrite (0x40000000) y WriteProperty para derechos extendidos específicos.

6. **Filtrar fideicomisarios no administradores**: excluya a los fideicomisarios administrativos esperados (administradores de dominio, administradores empresariales, SYSTEM, administradores) y marque las ACE donde usuarios o grupos sin privilegios tengan permisos peligrosos.

7. **Mapear rutas de ataque**: para cada hallazgo, documente la cadena de ataque potencial (por ejemplo, GenericAll en el usuario permite restablecer la contraseña, WriteDACL en el grupo permite agregarse al grupo).

8. **Generar informe de corrección**: genere un informe JSON con todas las ACE peligrosas, los objetos afectados, los fideicomisarios no administradores y los pasos de corrección recomendados.

## Salida esperada

```json
{
  "domain": "corp.example.com",
  "objects_scanned": 1247,
  "dangerous_aces_found": 8,
  "findings": [
    {
      "severity": "critical",
      "target_object": "CN=Domain Admins,CN=Users,DC=corp,DC=example,DC=com",
      "target_type": "group",
      "trustee": "CORP\\helpdesk-team",
      "permission": "GenericAll",
      "access_mask": "0x10000000",
      "ace_type": "ACCESS_ALLOWED",
      "attack_path": "GenericAll on Domain Admins group allows adding arbitrary members",
      "remediation": "Remove GenericAll ACE for helpdesk-team on Domain Admins"
    }
  ]
}
```
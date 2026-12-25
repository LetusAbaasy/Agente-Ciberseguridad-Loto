---
name: analizando-registros-de-servidor-web-para-intrusión
description: Analiza registros de acceso de Apache y Nginx para detectar intentos de inyección SQL, inclusión local de archivos, recorridos de directorios, huellas de escáneres web, y patrones de fuerza bruta. Utiliza coincidencia basada en expresiones regulares contra firmas de ataques OWASP, enriquecimiento con GeoIP para atribución de origen, y detección de anomalías estadísticas para outliers en frecuencia de solicitudes y tamaño de respuestas.
domain: cybersecurity
subdomain: security-operations
tags:
- analisis-de-registros-web
- registros-apache
- registros-nginx
- deteccion-inyeccion-sql
- deteccion-lfi
- recorrido-directorio
- deteccion-intrusion
nist_csf:
- DE.CM-01
- RS.MA-01
- GV.OV-01
- DE.AE-02
mitre_attack:
- T1190
- T1059.007
- T1110
- T1595.002
- T1505.003
---
# Analizando registros de servidor web para intrusión


## Cuándo usarlo

- Cuando se investigan incidentes de seguridad que requieren el análisis de registros de servidor web para intrusión
- Cuando se construyen reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas de SOC necesitan procedimientos estructurados para este tipo de análisis
- Cuando se valida la cobertura de supervisión de seguridad para técnicas relacionadas de ataque

## Requisitos previos

- Familiaridad con conceptos y herramientas de operaciones de seguridad
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de pruebas

## Instrucciones

1. Instala las dependencias: `pip install geoip2 user-agents`
2. Recopila registros de acceso del servidor web en formato combinado (Apache) o formato predeterminado de Nginx.
3. Analiza cada entrada de registro extrayendo: IP, timestamp, método, URI, código de estado, tamaño de respuesta, user-agent, referer.
4. Aplica reglas de detección:
   - Inyección SQL: `UNION SELECT`, `OR 1=1`, `' OR '`, patrones de codificación hexadecimal
   - LFI/Recorrido de directorios: `../`, `/etc/passwd`, `/proc/self`, `php://filter`
   - XSS: `<script>`, `javascript:`, `onerror=`, `onload=`
   - Firmas de escáneres: user-agents de nikto, sqlmap, dirbuster, gobuster, wfuzz
   - Fuerza bruta: más de 50 solicitudes POST a endpoints de inicio de sesión desde la misma IP en 5 minutos
5. Enriquece con datos GeoIP y genera un informe priorizado de hallazgos.

```bash
python scripts/agent.py --log-file /var/log/nginx/access.log --geoip-db GeoLite2-City.mmdb --output web_intrusion_report.json
```

## Ejemplos

### Detección de SQLi en URI
```
192.168.1.100 - - [15/Jan/2024:10:30:45 +0000] "GET /products?id=1' UNION SELECT username,password FROM users-- HTTP/1.1" 200 4532
```

### Detección mediante user-agent de escáneres
```
Nikto/2.1.6, sqlmap/1.7, DirBuster-1.0-RC1, gobuster/3.1.0
```
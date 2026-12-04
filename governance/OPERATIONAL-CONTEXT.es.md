[English](OPERATIONAL-CONTEXT.md) | [Español](OPERATIONAL-CONTEXT.es.md)

# Contexto operativo Agente Ciberseguridad Loto

**Clasificación de distribución:** Pública

Antes de preparar o ejecutar cualquier prueba, documentar una matriz inequívoca de origen a target.

| Campo | Valor requerido |
|---|---|
| Origen | Equipo, VM, WSL o contenedor exacto; propietario e identificador |
| Target | Activo exacto, entorno, propietario, hostname e IP aprobados |
| Ruta | Interfaces, NAT, VPN, proxy, DNS y controles intermedios |
| Acción | Valor exacto aprobado y técnica asociada |
| Herramienta | Producto, versión, hash o procedencia aprobada |
| Ventana | Inicio, fin y zona horaria |
| Límites | Tasa, concurrencia, presupuesto, duración y volumen |
| Telemetría | Logs, SIEM/EDR/WAF/NGFW y responsable que observa |
| Parada | Criterios, autoridad, canal y estado seguro |
| Reversa | Respaldo, pasos, responsable y comprobación |

No se debe cruzar de Windows a WSL, VM o contenedor, ni cambiar interfaz, IP, NAT, proxy, DNS o destino, sin actualizar y volver a aprobar la matriz. Producción exige aprobación explícita adicional. Ante discrepancias, detener y preservar el estado y los registros.

# Plantillas Mermaid Agente Ciberseguridad Loto

**Clasificación:** Interna  
Estas plantillas son puntos de partida. Sustituya únicamente datos aprobados y conserve la fuente `.md` junto al informe.

## Diagramas estructurales

### Class

```mermaid
classDiagram
  class Hallazgo {
    +String id
    +String severidad
    +validar()
  }
  class Evidencia {
    +String sha256
    +preservar()
  }
  Hallazgo "1" --> "1..*" Evidencia : sustenta
```

### Object

```mermaid
flowchart LR
  h1["h1:Hallazgo<br/>severidad=alta"] -->|sustentado por| e1["e1:Evidencia<br/>sha256=…"]
```

### Package

```mermaid
flowchart LR
  subgraph Ingesta
    A[Colector]
  end
  subgraph Analítica
    B[Normalizador] --> C[Correlador]
  end
  A --> B
```

### Composite Structure

```mermaid
flowchart TB
  subgraph MotorDeteccion
    P1[Puerto de eventos] --> Parser
    Parser --> Evaluador
    Evaluador --> P2[Puerto de alertas]
  end
```

### Component

```mermaid
flowchart LR
  UI[Componente Portal] --> API[Componente API]
  API --> DB[(Componente Datos)]
  API -. telemetría .-> SIEM[Componente SIEM]
```

### Deployment

```mermaid
flowchart TB
  subgraph NodoWeb["Nodo: servidor web"]
    Artefacto[Artefacto: portal]
  end
  subgraph NodoDatos["Nodo: servidor de datos"]
    Base[(Base de datos)]
  end
  Artefacto -->|TLS| Base
```

### Profile

```mermaid
classDiagram
  class Activo {
    <<criticalAsset>>
    +String propietario
  }
  class Control {
    <<securityControl>>
    +String estado
  }
  Activo --> Control : protegido por
```

## Diagramas de comportamiento

### Use Case

```mermaid
flowchart LR
  Analista([Analista SOC]) --> UC1([Investigar alerta])
  Propietario([Propietario]) --> UC2([Aprobar contención])
  UC1 --> UC2
```

### Activity

```mermaid
flowchart TD
  Inicio([Inicio]) --> Triage[Clasificar alerta]
  Triage --> Decision{¿Confirmada?}
  Decision -->|Sí| Contener[Contener]
  Decision -->|No| Cerrar[Cerrar como benigna]
  Contener --> Fin([Fin])
  Cerrar --> Fin
```

### State Machine

```mermaid
stateDiagram-v2
  [*] --> Detectado
  Detectado --> EnValidacion
  EnValidacion --> Confirmado: evidencia suficiente
  EnValidacion --> Rechazado: falso positivo
  Confirmado --> Contenido
  Contenido --> Cerrado
  Rechazado --> [*]
  Cerrado --> [*]
```

### Sequence

```mermaid
sequenceDiagram
  actor Analista
  participant SIEM
  participant EDR
  Analista->>SIEM: Consultar alerta
  SIEM-->>Analista: Eventos correlacionados
  Analista->>EDR: Solicitar aislamiento aprobado
  EDR-->>Analista: Resultado y evidencia
```

### Communication

```mermaid
flowchart LR
  A[Analista] -->|1: consulta| S[SIEM]
  S -->|2: eventos| A
  A -->|3: solicitud aprobada| E[EDR]
  E -->|4: resultado| A
```

### Timing

```mermaid
timeline
  title Línea temporal de respuesta
  08:00 : Detección
  08:10 : Triage
  08:25 : Confirmación
  08:40 : Contención aprobada
  09:15 : Recuperación
```

### Interaction Overview

```mermaid
flowchart TD
  Inicio([Inicio]) --> S1[Interacción: validar alerta]
  S1 --> D{¿Incidente?}
  D -->|Sí| S2[Interacción: contener activo]
  D -->|No| S3[Interacción: documentar benigno]
  S2 --> Fin([Fin])
  S3 --> Fin
```

## Mapas mentales

```mermaid
document-catalog
  root((Hallazgo))
    Evidencia
      Logs
      Hashes
    Riesgo
      Impacto
      Exposición
    Tratamiento
      Parche
      Detección
      Mitigación
```

## Gráficos Mermaid rápidos

```mermaid
pie showData
  title Estado de controles
  "Validado" : 60
  "Parcial" : 25
  "Pendiente" : 15
```

Para gráficos auditables, mapas de calor y embudos, prefiera el generador SVG local descrito en la habilidad. Mermaid depende de las capacidades de renderizado del host y debe conservarse como fuente cuando no exista renderizador disponible.

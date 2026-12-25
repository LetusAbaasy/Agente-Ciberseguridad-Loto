---`r`n---
name: building-role-mining-for-rbac-optimization
description: Aplicar técnicas de minería de roles ascendentes y descendentes, incluidos
  algoritmos de clustering y análisis formal de conceptos, para descubrir roles RBAC
  óptimos a partir de asignaciones existentes de usuarios y permisos, consolidar
  roles superpuestos y aplicar el mínimo privilegio. Usar cuando un programa de
  identidad necesite reducir la proliferación de roles o rediseñar su conjunto RBAC
  a partir de datos de acceso.
domain: cybersecurity
subdomain: identity-access-management
tags:
- rbac
- role-mining
- identity-governance
- access-control
- least-privilege
- clustering
nist_csf:
- PR.AA-01
- PR.AA-02
- PR.AA-05
- PR.AA-06
mitre_attack:
- T1078
- T1098
- T1069
---`r`n# Construcción de minería de roles para optimización de RBAC

## Descripción general

Role mining es el proceso de analizar asignaciones existentes de usuarios y permisos para descubrir roles óptimos para un sistema de Control de Acceso Basado en Roles (RBAC). Las organizaciones acumulan excesivos permisos con el tiempo mediante cambios de puesto, asignaciones de proyectos y otorgamientos de acceso ad hoc, lo que lleva a una "explosión de roles" donde miles de roles granulares existen con significativo sobreposición. La minería de roles utiliza análisis de datos —incluido clustering, análisis formal de conceptos y métodos basados en grafos— para consolidar permisos en un conjunto mínimo de roles que represente fielmente las funciones empresariales mientras se aplique el principio del mínimo privilegio.

## Cuándo usarlo

- Al desplegar o configurar la capacidad de minería de roles para optimización de RBAC en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Exportar asignaciones actuales de usuarios y permisos (CSV/basededatos)
- Acceso a una plataforma de gobernanza de identidad o servicio de directorio
- Python 3.9+ con pandas, scikit-learn, numpy
- Conocimientos de la estructura organizacional y funciones laborales
- Acceso a partes interesadas para talleres de validación de roles

## Conceptos clave

### Enfoques de Minería de Roles

| Enfoque | Descripción | Mejor para |
|---------|-------------|------------|
| Bottom-Up | Analizar permisos existentes y descubrir patrones habituales | Conjuntos de datos grandes con crecimiento orgánico de permisos |
| Top-Down | Diseñar roles desde requisitos empresariales y descripciones de puestos | RBAC verde o reestructuración organizacional |
| Hybrid | Combinar análisis bottom-up con validación empresarial top-down | La mayoría de entornos productivos |

### Algoritmos de Minería de Roles

**1. Clustering de Permisos**: Agrupar usuarios con conjuntos similares de permisos usando k-means o clustering jerárquico. Los usuarios en el mismo cluster comparten un rol habitual.

**2. Análisis Formal de Conceptos (FCA)**: Marco matemático que identifica el conjunto completo de conceptos (grupos de usuarios compartiendo conjuntos exactos de permisos) desde una matriz binaria de usuario-permiso.

**3. Minería Basada en Grafos**: Modelar usuarios y permisos como un grafo bipartito, luego encontrar subgrafos densos que representen roles candidatos.

**4. Descomposición Matricial Booleana**: Descomponer la matriz de usuario-permiso U en U ≈ R × P donde R mapea usuarios a roles y P mapea roles a permisos.

### Métricas de Minería de Roles

| Métrica | Fórmula | Objetivo |
|---------|---------|----------|
| Cantidad de Roles | Total de roles distintos después de la minería | Minimizar |
| Cobertura | Permisos explicados por roles minados / Total de permisos | > 95% |
| Complejidad Estructural Ponderada (WSC) | Suma de asignaciones rol-usuario + rol-permiso | Minimizar |
| Desviación | Permisos adicionales no cubiertos por roles asignados | < 5% |

## Flujo de trabajo

### Paso 1: Extraer Datos de Usuario y Permiso

Recopilar el estado actual de acceso desde todas las fuentes de identidad:

```python
import pandas as pd
import numpy as np

# Load user-permission assignments
# Format: user_id, permission_id (one row per assignment)
assignments = pd.read_csv("user_permissions.csv")

# Create binary user-permission matrix (UPA matrix)
upa_matrix = assignments.pivot_table(
    index="user_id",
    columns="permission_id",
    aggfunc="size",
    fill_value=0
)
upa_matrix = (upa_matrix > 0).astype(int)

print(f"Users: {upa_matrix.shape[0]}")
print(f"Permissions: {upa_matrix.shape[1]}")
print(f"Assignments: {assignments.shape[0]}")
print(f"Density: {upa_matrix.values.sum() / upa_matrix.size:.2%}")
```

### Paso 2: Descubrimiento de Roles Bottom-Up usando Clustering

```python
from sklearn.cluster import AgglomerativeClustering
from sklearn.metrics import silhouette_score

def find_optimal_clusters(matrix, max_k=50):
    """Find optimal number of roles using silhouette analysis."""
    scores = []
    for k in range(2, min(max_k, matrix.shape[0])):
        clustering = AgglomerativeClustering(
            n_clusters=k, metric="jaccard", linkage="average"
        )
        labels = clustering.fit_predict(matrix)
        score = silhouette_score(matrix, labels, metric="jaccard")
        scores.append((k, score))

    optimal_k = max(scores, key=lambda x: x[1])[0]
    return optimal_k, scores

def mine_roles_clustering(upa_matrix, n_clusters):
    """Mine roles using hierarchical clustering on Jaccard distance."""
    clustering = AgglomerativeClustering(
        n_clusters=n_clusters, metric="jaccard", linkage="average"
    )
    user_matrix = upa_matrix.values
    labels = clustering.fit_predict(user_matrix)

    roles = {}
    for cluster_id in range(n_clusters):
        cluster_users = upa_matrix.index[labels == cluster_id]
        cluster_permissions = upa_matrix.loc[cluster_users]

        # Core role = permissions held by >80% of cluster members
        permission_frequency = cluster_permissions.mean()
        core_permissions = permission_frequency[permission_frequency >= 0.8].index.tolist()

        roles[f"Role_{cluster_id}"] = {
            "permissions": core_permissions,
            "user_count": len(cluster_users),
            "users": cluster_users.tolist(),
            "coverage": permission_frequency[permission_frequency >= 0.8].mean()
        }

    return roles, labels
```

### Paso 3: Análisis Formal de Conceptos

```python
def mine_roles_fca(upa_matrix, min_support=3):
    """Mine roles using Formal Concept Analysis (frequent closed itemsets)."""
    from itertools import combinations

    users = upa_matrix.index.tolist()
    permissions = upa_matrix.columns.tolist()

    concepts = []

    # Find all maximal permission sets shared by at least min_support users
    for size in range(len(permissions), 0, -1):
        for perm_combo in combinations(permissions, size):
            perm_set = set(perm_combo)
            # Find users who have ALL permissions in this set
            matching_users = []
            for user in users:
                user_perms = set(upa_matrix.columns[upa_matrix.loc[user] == 1])
                if perm_set.issubset(user_perms):
                    matching_users.append(user)

            if len(matching_users) >= min_support:
                # Check if this is a closed concept (no superset with same extent)
                is_closed = True
                for concept in concepts:
                    if set(matching_users) == set(concept["users"]) and \
                       perm_set.issubset(set(concept["permissions"])):
                        is_closed = False
                        break

                if is_closed:
                    concepts.append({
                        "permissions": list(perm_set),
                        "users": matching_users,
                        "support": len(matching_users)
                    })

        if len(concepts) > 100:  # Limit for performance
            break

    return concepts
```

### Paso 4: Evaluar y Seleccionar Roles

```python
def evaluate_role_set(roles, upa_matrix):
    """Evaluate the quality of a mined role set."""
    total_assignments = upa_matrix.values.sum()
    covered_assignments = 0
    extra_assignments = 0

    for role_name, role_data in roles.items():
        role_perms = set(role_data["permissions"])
        for user in role_data["users"]:
            user_perms = set(upa_matrix.columns[upa_matrix.loc[user] == 1])
            covered = role_perms.intersection(user_perms)
            extra = role_perms - user_perms
            covered_assignments += len(covered)
            extra_assignments += len(extra)

    metrics = {
        "total_roles": len(roles),
        "total_assignments": total_assignments,
        "covered_assignments": covered_assignments,
        "coverage_rate": covered_assignments / total_assignments if total_assignments else 0,
        "extra_permissions": extra_assignments,
        "deviation_rate": extra_assignments / (covered_assignments + extra_assignments) if (covered_assignments + extra_assignments) else 0,
        "avg_role_size": np.mean([len(r["permissions"]) for r in roles.values()]),
        "avg_users_per_role": np.mean([r["user_count"] for r in roles.values()]),
    }
    return metrics
```

### Paso 5: Validación Empresarial

Después de minar roles candidatos:

1. Mapear roles minados a funciones empresariales (departamento, título laboral)
2. Realizar talleres con gerentes de unidades de negocio para validar definiciones de rol
3. Identificar permisos atípicos que indiquen configuración incorrecta
4. Refinar roles según retroalimentación y reevaluar métricas
5. Documentar definiciones de rol con justificación empresarial

## Checklist de Validación

- [ ] Matriz de usuario-permiso extraída desde todas las fuentes de identidad
- [ ] Varios algoritmos de minería comparados (clustering, FCA)
- [ ] Cantidad óptima de roles determinada mediante análisis de silueta o WSC
- [ ] Tasa de cobertura superior al 95% de asignaciones existentes
- [ ] Tasa de desviación inferior al 5% (permisos adicionales mínimos)
- [ ] Roles minados validados con partes interesadas empresariales
- [ ] Jerarquía de roles definida (herencia padre-hijo)
- [ ] Permiso atípico/outlier documentado
- [ ] Plan de migración creado para transición al nuevo modelo de rol
- [ ] Proceso continuo de gobernanza de roles definido

## Referencias

- [Minería de Roles: Optimización de RBAC - NIST](https://csrc.nist.gov/projects/role-based-access-control)
- [RBAC Estándar - ANSI/INCITS 359-2012](https://www.incits.org/)
- [Análisis Formal de Conceptos para Ingeniería de Roles](https://link.springer.com/chapter/10.1007/978-3-540-73070-6_7)
- [Documentación de Clustering de scikit-learn](https://scikit-learn.org/stable/modules/clustering.html)
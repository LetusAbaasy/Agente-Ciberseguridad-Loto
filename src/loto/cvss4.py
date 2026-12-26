"""Cálculo local de puntuaciones CVSS v4.0 según la especificación oficial FIRST.org.

Implementa la clasificación en MacroVectores (EQ1-EQ6), la tabla oficial de 270
entradas y la interpolación por distancia máxima descrita en:
https://www.first.org/cvss/v4-0/specification-document

Atribución de la tabla y algoritmo de referencia:
Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors (BSD-3-Clause).
"""
from __future__ import annotations

import math
from decimal import ROUND_HALF_UP
from decimal import Decimal as D
from typing import Any

EPSILON = 1e-6

METRICS_MANDATORY = (
    "AV", "AC", "AT", "PR", "UI",
    "VC", "VI", "VA",
    "SC", "SI", "SA",
)

METRICS_VALUES: dict[str, set[str]] = {
    "AV": {"N", "A", "L", "P"},
    "AC": {"L", "H"},
    "AT": {"N", "P"},
    "PR": {"N", "L", "H"},
    "UI": {"N", "P", "A"},
    "VC": {"H", "L", "N"},
    "VI": {"H", "L", "N"},
    "VA": {"H", "L", "N"},
    "SC": {"H", "L", "N"},
    "SI": {"H", "L", "N"},
    "SA": {"H", "L", "N"},
    "S": {"X", "N", "P"},
    "AU": {"X", "N", "Y"},
    "R": {"X", "A", "U", "I"},
    "V": {"X", "D", "C"},
    "RE": {"X", "L", "M", "H"},
    "U": {"X", "Clear", "Green", "Amber", "Red"},
    "MAV": {"X", "N", "A", "L", "P"},
    "MAC": {"X", "L", "H"},
    "MAT": {"X", "N", "P"},
    "MPR": {"X", "N", "L", "H"},
    "MUI": {"X", "N", "P", "A"},
    "MVC": {"X", "H", "L", "N"},
    "MVI": {"X", "H", "L", "N"},
    "MVA": {"X", "H", "L", "N"},
    "MSC": {"X", "H", "L", "N"},
    "MSI": {"X", "S", "H", "L", "N"},
    "MSA": {"X", "S", "H", "L", "N"},
    "CR": {"X", "H", "M", "L"},
    "IR": {"X", "H", "M", "L"},
    "AR": {"X", "H", "M", "L"},
    "E": {"X", "A", "P", "U"},
}

MAX_COMPOSED: dict[str, dict[str, Any]] = {
    "eq1": {
        "0": ["AV:N/PR:N/UI:N/"],
        "1": ["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"],
        "2": ["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"],
    },
    "eq2": {
        "0": ["AC:L/AT:N/"],
        "1": ["AC:H/AT:N/", "AC:L/AT:P/"],
    },
    "eq3": {
        "0": {
            "0": ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"],
            "1": [
                "VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/",
                "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/",
            ],
        },
        "1": {
            "0": [
                "VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/",
                "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/",
            ],
            "1": [
                "VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/",
                "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
                "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/",
                "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
                "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/",
            ],
        },
        "2": {
            "1": ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"],
        },
    },
    "eq4": {
        "0": ["SC:H/SI:S/SA:S/"],
        "1": ["SC:H/SI:H/SA:H/"],
        "2": ["SC:L/SI:L/SA:L/"],
    },
    "eq5": {
        "0": ["E:A/"],
        "1": ["E:P/"],
        "2": ["E:U/"],
    },
}

MAX_SEVERITY: dict[str, dict[str, Any]] = {
    "eq1": {"0": 1, "1": 4, "2": 5},
    "eq2": {"0": 1, "1": 2},
    "eq3eq6": {
        "0": {"0": 7, "1": 6},
        "1": {"0": 8, "1": 8},
        "2": {"1": 10},
    },
    "eq4": {"0": 6, "1": 5, "2": 4},
    "eq5": {"0": 1, "1": 1, "2": 1},
}

CVSS_LOOKUP_GLOBAL: dict[str, float] = {
    "000000": 10.0, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5, "000021": 9.2,
    "000100": 10.0, "000101": 9.6, "000110": 9.3, "000111": 8.7, "000120": 9.1, "000121": 8.1,
    "000200": 9.3, "000201": 9.0, "000210": 8.9, "000211": 8.0, "000220": 8.1, "000221": 6.8,
    "001000": 9.8, "001001": 9.5, "001010": 9.5, "001011": 9.2, "001020": 9.0, "001021": 8.4,
    "001100": 9.3, "001101": 9.2, "001110": 8.9, "001111": 8.1, "001120": 8.1, "001121": 6.5,
    "001200": 8.8, "001201": 8.0, "001210": 7.8, "001211": 7.0, "001220": 6.9, "001221": 4.8,
    "002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9, "002111": 6.9, "002121": 5.0,
    "002201": 6.9, "002211": 5.5, "002221": 2.7,
    "010000": 9.9, "010001": 9.7, "010010": 9.5, "010011": 9.2, "010020": 9.2, "010021": 8.5,
    "010100": 9.5, "010101": 9.1, "010110": 9.0, "010111": 8.3, "010120": 8.4, "010121": 7.1,
    "010200": 9.2, "010201": 8.1, "010210": 8.2, "010211": 7.1, "010220": 7.2, "010221": 5.3,
    "011000": 9.5, "011001": 9.3, "011010": 9.2, "011011": 8.5, "011020": 8.5, "011021": 7.3,
    "011100": 9.2, "011101": 8.2, "011110": 8.0, "011111": 7.2, "011120": 7.0, "011121": 5.9,
    "011200": 8.4, "011201": 7.0, "011210": 7.1, "011211": 5.2, "011220": 5.0, "011221": 3.0,
    "012001": 8.6, "012011": 7.5, "012021": 5.2, "012101": 7.1, "012111": 5.2, "012121": 2.9,
    "012201": 6.3, "012211": 2.9, "012221": 1.7,
    "100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1, "100021": 8.1,
    "100100": 9.4, "100101": 8.9, "100110": 8.6, "100111": 7.4, "100120": 7.7, "100121": 6.4,
    "100200": 8.7, "100201": 7.5, "100210": 7.4, "100211": 6.3, "100220": 6.3, "100221": 4.9,
    "101000": 9.4, "101001": 8.9, "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7,
    "101100": 8.6, "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5.0,
    "101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2, "101221": 2.5,
    "102001": 8.3, "102011": 7.0, "102021": 5.4, "102101": 6.5, "102111": 5.8, "102121": 2.6,
    "102201": 5.3, "102211": 2.1, "102221": 1.3,
    "110000": 9.5, "110001": 9.0, "110010": 8.8, "110011": 7.6, "110020": 7.6, "110021": 7.0,
    "110100": 9.0, "110101": 7.7, "110110": 7.5, "110111": 6.2, "110120": 6.1, "110121": 5.3,
    "110200": 7.7, "110201": 6.6, "110210": 6.8, "110211": 5.9, "110220": 5.2, "110221": 3.0,
    "111000": 8.9, "111001": 7.8, "111010": 7.6, "111011": 6.7, "111020": 6.2, "111021": 5.8,
    "111100": 7.4, "111101": 5.9, "111110": 5.7, "111111": 5.7, "111120": 4.7, "111121": 2.3,
    "111200": 6.1, "111201": 5.2, "111210": 5.7, "111211": 2.9, "111220": 2.4, "111221": 1.6,
    "112001": 7.1, "112011": 5.9, "112021": 3.0, "112101": 5.8, "112111": 2.6, "112121": 1.5,
    "112201": 2.3, "112211": 1.3, "112221": 0.6,
    "200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5, "200021": 5.8,
    "200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1, "200120": 5.6, "200121": 3.4,
    "200200": 7.0, "200201": 5.4, "200210": 5.2, "200211": 4.0, "200220": 4.0, "200221": 2.2,
    "201000": 8.5, "201001": 7.5, "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1,
    "201100": 7.2, "201101": 5.7, "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
    "201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9, "201221": 0.8,
    "202001": 6.4, "202011": 5.1, "202021": 2.0, "202101": 4.7, "202111": 2.1, "202121": 1.1,
    "202201": 2.4, "202211": 0.9, "202221": 0.4,
    "210000": 8.8, "210001": 7.5, "210010": 7.3, "210011": 5.3, "210020": 6.0, "210021": 5.0,
    "210100": 7.3, "210101": 5.5, "210110": 5.9, "210111": 4.0, "210120": 4.1, "210121": 2.0,
    "210200": 5.4, "210201": 4.3, "210210": 4.5, "210211": 2.2, "210220": 2.0, "210221": 1.1,
    "211000": 7.5, "211001": 5.5, "211010": 5.8, "211011": 4.5, "211020": 4.0, "211021": 2.1,
    "211100": 6.1, "211101": 5.1, "211110": 4.8, "211111": 1.8, "211120": 2.0, "211121": 0.9,
    "211200": 4.6, "211201": 1.8, "211210": 1.7, "211211": 0.7, "211220": 0.8, "211221": 0.2,
    "212001": 5.3, "212011": 2.4, "212021": 1.4, "212101": 2.4, "212111": 1.2, "212121": 0.5,
    "212201": 1.0, "212211": 0.3, "212221": 0.1,
}

_METRIC_LEVELS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
    "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2},
    "AC": {"L": 0.0, "H": 0.1},
    "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VI": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.1, "L": 0.2, "N": 0.3},
    "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "IR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}

_ENV_METRICS = ("MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA", "CR", "IR", "AR")


def _final_rounding(value: float) -> float:
    return float(D(value + EPSILON).quantize(D("0.1"), rounding=ROUND_HALF_UP))


def _parse_vector(vector: str) -> dict[str, str] | None:
    if not isinstance(vector, str):
        return None
    text = vector.strip()
    if not text.startswith("CVSS:4.0/") or text.endswith("/"):
        return None
    metrics: dict[str, str] = {}
    for field in text[9:].split("/"):
        if not field or ":" not in field:
            return None
        key, val = field.split(":", 1)
        key_up = key.upper()
        if key_up == "U":
            val_norm = val.capitalize()
        else:
            val_norm = val.upper()
        if key_up in metrics or key_up not in METRICS_VALUES or val_norm not in METRICS_VALUES[key_up]:
            return None
        metrics[key_up] = val_norm
    if any(req not in metrics for req in METRICS_MANDATORY):
        return None
    for abbr in ("MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA"):
        if abbr not in metrics or metrics[abbr] == "X":
            metrics[abbr] = metrics[abbr[1:]]
    for abbr in ("S", "AU", "R", "V", "RE", "U", "CR", "IR", "AR", "E"):
        metrics.setdefault(abbr, "X")
    return metrics


def _effective(metrics: dict[str, str], name: str) -> str:
    selected = metrics.get(name, "X")
    if name == "E" and selected == "X":
        return "A"
    if name in ("CR", "IR", "AR") and selected == "X":
        return "H"
    mod_name = "M" + name
    if mod_name in metrics and metrics[mod_name] != "X":
        return metrics[mod_name]
    return selected


def _macro_vector(metrics: dict[str, str]) -> str:
    av = _effective(metrics, "AV")
    pr = _effective(metrics, "PR")
    ui = _effective(metrics, "UI")
    if av == "N" and pr == "N" and ui == "N":
        eq1 = "0"
    elif (av == "N" or pr == "N" or ui == "N") and av != "P":
        eq1 = "1"
    else:
        eq1 = "2"

    eq2 = "0" if _effective(metrics, "AC") == "L" and _effective(metrics, "AT") == "N" else "1"

    vc = _effective(metrics, "VC")
    vi = _effective(metrics, "VI")
    va = _effective(metrics, "VA")
    if vc == "H" and vi == "H":
        eq3 = "0"
    elif vc == "H" or vi == "H" or va == "H":
        eq3 = "1"
    else:
        eq3 = "2"

    sc = _effective(metrics, "SC")
    si = _effective(metrics, "SI")
    sa = _effective(metrics, "SA")
    if _effective(metrics, "MSI") == "S" or _effective(metrics, "MSA") == "S":
        eq4 = "0"
    elif sc == "H" or si == "H" or sa == "H":
        eq4 = "1"
    else:
        eq4 = "2"

    e = _effective(metrics, "E")
    eq5 = "0" if e == "A" else ("1" if e == "P" else "2")

    cr = _effective(metrics, "CR")
    ir = _effective(metrics, "IR")
    ar = _effective(metrics, "AR")
    if (cr == "H" and vc == "H") or (ir == "H" and vi == "H") or (ar == "H" and va == "H"):
        eq6 = "0"
    else:
        eq6 = "1"

    return eq1 + eq2 + eq3 + eq4 + eq5 + eq6


def _extract_metric(metric: str, vector_fragment: str) -> str:
    prefix = metric + ":"
    start = vector_fragment.index(prefix) + len(prefix)
    end = vector_fragment.find("/", start)
    return vector_fragment[start:] if end == -1 else vector_fragment[start:end]


def _nomenclature(vector: str) -> str:
    keys = {field.split(":", 1)[0].upper() for field in vector.strip()[9:].split("/") if ":" in field}
    has_t = "E" in keys
    has_e = any(k in keys for k in _ENV_METRICS)
    if has_t and has_e:
        return "CVSS-BTE"
    if has_t:
        return "CVSS-BT"
    if has_e:
        return "CVSS-BE"
    return "CVSS-B"


def cvss_v40_severity(score: float) -> str:
    if score == 0.0:
        return "none"
    if score <= 3.9:
        return "low"
    if score <= 6.9:
        return "medium"
    if score <= 8.9:
        return "high"
    return "critical"


def cvss_v40_evaluate(vector: str) -> dict[str, Any] | None:
    """Evalúa un vector CVSS v4.0 y devuelve score, severidad, macrovector y nomenclatura."""
    metrics = _parse_vector(vector)
    if metrics is None:
        return None
    if all(_effective(metrics, m) == "N" for m in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return {
            "version": "4.0",
            "vector": vector.strip(),
            "base_score": 0.0,
            "severity": "none",
            "macro_vector": _macro_vector(metrics),
            "nomenclature": _nomenclature(vector),
        }

    macro = _macro_vector(metrics)
    value = CVSS_LOOKUP_GLOBAL[macro]
    eq1_v, eq2_v, eq3_v, eq4_v, eq5_v, eq6_v = (int(ch) for ch in macro)

    eq1_next = f"{eq1_v + 1}{eq2_v}{eq3_v}{eq4_v}{eq5_v}{eq6_v}"
    eq2_next = f"{eq1_v}{eq2_v + 1}{eq3_v}{eq4_v}{eq5_v}{eq6_v}"
    eq4_next = f"{eq1_v}{eq2_v}{eq3_v}{eq4_v + 1}{eq5_v}{eq6_v}"
    eq5_next = f"{eq1_v}{eq2_v}{eq3_v}{eq4_v}{eq5_v + 1}{eq6_v}"

    if eq3_v == 1 and eq6_v == 1:
        score_eq3eq6_next = CVSS_LOOKUP_GLOBAL.get(f"{eq1_v}{eq2_v}{eq3_v + 1}{eq4_v}{eq5_v}{eq6_v}", math.nan)
    elif eq3_v == 0 and eq6_v == 1:
        score_eq3eq6_next = CVSS_LOOKUP_GLOBAL.get(f"{eq1_v}{eq2_v}{eq3_v + 1}{eq4_v}{eq5_v}{eq6_v}", math.nan)
    elif eq3_v == 1 and eq6_v == 0:
        score_eq3eq6_next = CVSS_LOOKUP_GLOBAL.get(f"{eq1_v}{eq2_v}{eq3_v}{eq4_v}{eq5_v}{eq6_v + 1}", math.nan)
    elif eq3_v == 0 and eq6_v == 0:
        left = CVSS_LOOKUP_GLOBAL.get(f"{eq1_v}{eq2_v}{eq3_v}{eq4_v}{eq5_v}{eq6_v + 1}", math.nan)
        right = CVSS_LOOKUP_GLOBAL.get(f"{eq1_v}{eq2_v}{eq3_v + 1}{eq4_v}{eq5_v}{eq6_v}", math.nan)
        score_eq3eq6_next = max(left, right)
    else:
        score_eq3eq6_next = CVSS_LOOKUP_GLOBAL.get(f"{eq1_v}{eq2_v}{eq3_v + 1}{eq4_v}{eq5_v}{eq6_v + 1}", math.nan)

    score_eq1_next = CVSS_LOOKUP_GLOBAL.get(eq1_next, math.nan)
    score_eq2_next = CVSS_LOOKUP_GLOBAL.get(eq2_next, math.nan)
    score_eq4_next = CVSS_LOOKUP_GLOBAL.get(eq4_next, math.nan)
    score_eq5_next = CVSS_LOOKUP_GLOBAL.get(eq5_next, math.nan)

    eq1_maxes = MAX_COMPOSED["eq1"][macro[0]]
    eq2_maxes = MAX_COMPOSED["eq2"][macro[1]]
    eq3_eq6_maxes = MAX_COMPOSED["eq3"][macro[2]][macro[5]]
    eq4_maxes = MAX_COMPOSED["eq4"][macro[3]]
    eq5_maxes = MAX_COMPOSED["eq5"][macro[4]]

    distances: dict[str, float] = {}
    for m1 in eq1_maxes:
        for m2 in eq2_maxes:
            for m36 in eq3_eq6_maxes:
                for m4 in eq4_maxes:
                    for m5 in eq5_maxes:
                        max_vec = m1 + m2 + m36 + m4 + m5
                        cand = {
                            k: _METRIC_LEVELS[k][_effective(metrics, k)]
                            - _METRIC_LEVELS[k][_extract_metric(k, max_vec)]
                            for k in _METRIC_LEVELS
                        }
                        if any(v < 0 for v in cand.values()):
                            continue
                        distances = cand
                        break
                    if distances:
                        break
                if distances:
                    break
            if distances:
                break
        if distances:
            break

    if not distances:
        return None

    cur_eq1 = distances["AV"] + distances["PR"] + distances["UI"]
    cur_eq2 = distances["AC"] + distances["AT"]
    cur_eq3eq6 = (
        distances["VC"] + distances["VI"] + distances["VA"]
        + distances["CR"] + distances["IR"] + distances["AR"]
    )
    cur_eq4 = distances["SC"] + distances["SI"] + distances["SA"]

    step = 0.1
    avail_eq1 = value - score_eq1_next
    avail_eq2 = value - score_eq2_next
    avail_eq3eq6 = value - score_eq3eq6_next
    avail_eq4 = value - score_eq4_next
    avail_eq5 = value - score_eq5_next

    n_existing = 0
    total_norm = 0.0
    if not math.isnan(avail_eq1) and avail_eq1 >= 0:
        n_existing += 1
        total_norm += avail_eq1 * (cur_eq1 / (MAX_SEVERITY["eq1"][macro[0]] * step))
    if not math.isnan(avail_eq2) and avail_eq2 >= 0:
        n_existing += 1
        total_norm += avail_eq2 * (cur_eq2 / (MAX_SEVERITY["eq2"][macro[1]] * step))
    if not math.isnan(avail_eq3eq6) and avail_eq3eq6 >= 0:
        n_existing += 1
        total_norm += avail_eq3eq6 * (cur_eq3eq6 / (MAX_SEVERITY["eq3eq6"][macro[2]][macro[5]] * step))
    if not math.isnan(avail_eq4) and avail_eq4 >= 0:
        n_existing += 1
        total_norm += avail_eq4 * (cur_eq4 / (MAX_SEVERITY["eq4"][macro[3]] * step))
    if not math.isnan(avail_eq5) and avail_eq5 >= 0:
        n_existing += 1

    mean_distance = 0.0 if n_existing == 0 else total_norm / n_existing
    final_score = _final_rounding(max(0.0, min(10.0, value - mean_distance)))
    return {
        "version": "4.0",
        "vector": vector.strip(),
        "base_score": final_score,
        "severity": cvss_v40_severity(final_score),
        "macro_vector": macro,
        "nomenclature": _nomenclature(vector),
    }


def cvss_v40_score(vector: str) -> float | None:
    """Calcula la puntuación CVSS v4.0 desde el vector o devuelve None si es inválido."""
    result = cvss_v40_evaluate(vector)
    return None if result is None else float(result["base_score"])

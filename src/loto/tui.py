"""Interfaz TUI interactiva opcional de Loto basada en Textual (extra ``agente-loto[tui]``).

Permite navegar hallazgos de un ``assessment.json``, aplicar overrides SSVC/VEX
y lanzar resúmenes locales (``loto llm summarize``) directamente desde terminal.
"""
from __future__ import annotations

import json
import pathlib
from typing import Any, ClassVar

from .local_llm import (
    DEFAULT_LOCAL_LLM_URL,
    LocalLLMClient,
    LocalLLMError,
    summarize_assessment_local,
)

SSVC_DECISIONS: tuple[str, ...] = ("Act", "Attend", "Track*", "Track")
VEX_STATUSES: tuple[str, ...] = ("affected", "not_affected", "fixed", "under_investigation")


def has_textual() -> bool:
    """Indica si el extra opcional ``textual`` está instalado en el entorno."""
    try:
        import textual  # type: ignore[import-not-found]  # noqa: F401
    except ImportError:
        return False
    return True


def apply_finding_override(
    doc: dict[str, Any],
    finding_id: str,
    *,
    ssvc_decision: str | None = None,
    vex_status: str | None = None,
    vex_justification: str | None = None,
) -> dict[str, Any]:
    """Aplica un override SSVC/VEX sobre un hallazgo en memoria y devuelve el hallazgo actualizado."""
    findings = doc.get("findings")
    if not isinstance(findings, list):
        raise ValueError("El documento no contiene una lista válida en 'findings'.")
    if ssvc_decision is not None and ssvc_decision not in SSVC_DECISIONS:
        raise ValueError(f"Decisión SSVC inválida: {ssvc_decision}. Opciones: {', '.join(SSVC_DECISIONS)}")
    if vex_status is not None and vex_status not in VEX_STATUSES:
        raise ValueError(f"Estado VEX inválido: {vex_status}. Opciones: {', '.join(VEX_STATUSES)}")

    for item in findings:
        if not isinstance(item, dict):
            continue
        fid = str(item.get("finding_id") or item.get("id") or "")
        if fid != finding_id:
            continue
        if ssvc_decision is not None:
            item["ssvc_decision"] = ssvc_decision
            reporting = item.get("reporting")
            if isinstance(reporting, dict) and isinstance(reporting.get("ssvc"), dict):
                reporting["ssvc"]["decision"] = ssvc_decision
                reporting["ssvc"]["status"] = "decided"
        if vex_status is not None:
            item["vex_status"] = vex_status
        if vex_justification is not None:
            item["vex_justification"] = vex_justification.strip()
        return item

    raise KeyError(f"No se encontró el hallazgo '{finding_id}'.")


def _format_finding_detail(item: dict[str, Any]) -> str:
    fid = str(item.get("finding_id") or item.get("id") or "")
    title = str(item.get("title") or fid)
    sev = str(item.get("severity") or "not_determined")
    status = str(item.get("status") or "unverified")
    ssvc = str(item.get("ssvc_decision") or "")
    vex = str(item.get("vex_status") or "")
    vex_just = str(item.get("vex_justification") or "")
    sla = str(item.get("sla_due_date") or item.get("sla_due") or "")
    sources = item.get("sources") if isinstance(item.get("sources"), list) else []
    facts = item.get("facts") if isinstance(item.get("facts"), list) else []
    recs = item.get("recommendations") if isinstance(item.get("recommendations"), list) else []

    lines = [
        f"ID: {fid}",
        f"Título: {title}",
        f"Severidad: {sev} | Estado: {status}",
        f"SSVC: {ssvc or '-'} | VEX: {vex or '-'} | SLA: {sla or '-'}",
    ]
    if vex_just:
        lines.append(f"Justificación VEX: {vex_just}")
    if sources:
        lines.append(f"Orígenes (dedup): {', '.join(str(s) for s in sources)}")
    if facts:
        lines.append("\nHechos:")
        lines.extend(f"  - {f}" for f in facts[:10])
    if recs:
        lines.append("\nRecomendaciones:")
        lines.extend(f"  - {r}" for r in recs[:10])
    return "\n".join(lines)


def launch_tui(
    assessment_path: pathlib.Path,
    *,
    llm_url: str = DEFAULT_LOCAL_LLM_URL,
    llm_model: str | None = None,
) -> int:
    """Lanza la aplicación terminal interactiva con Textual para navegar y triar hallazgos."""
    if not has_textual():
        raise RuntimeError(
            "La TUI requiere el extra opcional 'textual'. "
            "Instálalo con: pip install 'agente-loto[tui]'"
        )

    from textual.app import App, ComposeResult  # type: ignore[import-not-found]
    from textual.binding import Binding  # type: ignore[import-not-found]
    from textual.containers import Horizontal, Vertical  # type: ignore[import-not-found]
    from textual.widgets import DataTable, Footer, Header, Input, Static  # type: ignore[import-not-found]

    resolved = assessment_path.resolve()
    doc: dict[str, Any] = json.loads(resolved.read_text(encoding="utf-8-sig"))
    findings: list[dict[str, Any]] = [
        f for f in (doc.get("findings") or []) if isinstance(f, dict)
    ]

    class LotoTUI(App[None]):  # type: ignore[misc]
        """Navegador interactivo de hallazgos Loto con overrides SSVC/VEX y resumen LLM."""

        TITLE = f"Loto TUI — {resolved.name}"
        BINDINGS: ClassVar[list[Binding]] = [
            Binding("q", "quit", "Salir"),
            Binding("s", "save", "Guardar"),
            Binding("a", "ssvc_act", "SSVC: Act"),
            Binding("t", "ssvc_attend", "SSVC: Attend"),
            Binding("k", "ssvc_track", "SSVC: Track"),
            Binding("n", "vex_not_affected", "VEX: not_affected"),
            Binding("f", "vex_fixed", "VEX: fixed"),
            Binding("l", "llm_summary", "LLM Summarize"),
        ]
        CSS = """
        #main { height: 1fr; }
        #findings { width: 55%; height: 100%; }
        #detail-pane { width: 45%; height: 100%; padding: 0 1; }
        #detail { height: 1fr; border: solid #334155; padding: 1; }
        #status-bar { height: 3; border: solid #1e293b; padding: 0 1; }
        #vex-just { margin-top: 1; }
        """

        def __init__(self) -> None:
            super().__init__()
            self._selected_id: str | None = None
            self._dirty = False

        def compose(self) -> ComposeResult:
            yield Header()
            with Horizontal(id="main"):
                yield DataTable(id="findings")
                with Vertical(id="detail-pane"):
                    yield Static("Selecciona un hallazgo.", id="detail")
                    yield Input(placeholder="Justificación VEX (opcional)...", id="vex-just")
                    yield Static("Listo.", id="status-bar")
            yield Footer()

        def on_mount(self) -> None:
            table = self.query_one("#findings", DataTable)
            table.cursor_type = "row"
            table.add_columns("ID", "Severidad", "SSVC", "VEX", "SLA", "Título")
            self._refresh_table()

        def _refresh_table(self) -> None:
            table = self.query_one("#findings", DataTable)
            table.clear()
            for item in findings:
                fid = str(item.get("finding_id") or item.get("id") or "")
                sev = str(item.get("severity") or "")
                ssvc = str(item.get("ssvc_decision") or "")
                vex = str(item.get("vex_status") or "")
                sla = str(item.get("sla_due_date") or item.get("sla_due") or "")
                title = str(item.get("title") or fid)[:48]
                table.add_row(fid, sev, ssvc, vex, sla, title, key=fid)

        def _set_status(self, message: str) -> None:
            self.query_one("#status-bar", Static).update(message)

        def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
            if event.row_key is None or event.row_key.value is None:
                return
            fid = str(event.row_key.value)
            self._selected_id = fid
            for item in findings:
                if str(item.get("finding_id") or item.get("id") or "") == fid:
                    self.query_one("#detail", Static).update(_format_finding_detail(item))
                    break

        def _apply_override(
            self,
            *,
            ssvc_decision: str | None = None,
            vex_status: str | None = None,
        ) -> None:
            if not self._selected_id:
                self._set_status("Selecciona un hallazgo primero.")
                return
            just_input = self.query_one("#vex-just", Input).value.strip()
            just = just_input if just_input else None
            updated = apply_finding_override(
                doc,
                self._selected_id,
                ssvc_decision=ssvc_decision,
                vex_status=vex_status,
                vex_justification=just if vex_status is not None else None,
            )
            self._dirty = True
            self._refresh_table()
            self.query_one("#detail", Static).update(_format_finding_detail(updated))
            self._set_status(f"Override aplicado a {self._selected_id} (sin guardar — pulsa 's').")

        def action_ssvc_act(self) -> None:
            self._apply_override(ssvc_decision="Act")

        def action_ssvc_attend(self) -> None:
            self._apply_override(ssvc_decision="Attend")

        def action_ssvc_track(self) -> None:
            self._apply_override(ssvc_decision="Track")

        def action_vex_not_affected(self) -> None:
            self._apply_override(vex_status="not_affected")

        def action_vex_fixed(self) -> None:
            self._apply_override(vex_status="fixed")

        def action_save(self) -> None:
            if not self._dirty:
                self._set_status("Sin cambios pendientes.")
                return
            resolved.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            self._dirty = False
            self._set_status(f"Guardado en {resolved.name}.")

        def action_llm_summary(self) -> None:
            self._set_status("Consultando LLM local...")
            try:
                client = LocalLLMClient(base_url=llm_url, model=llm_model or "local-model")
                result = summarize_assessment_local(doc, client=client)
                summary = str(result.get("summary") or result)
                self.query_one("#detail", Static).update(f"Resumen LLM local:\n\n{summary}")
                self._set_status("Resumen LLM generado localmente.")
            except LocalLLMError as exc:
                self._set_status(f"LLM local no disponible: {exc}")

    LotoTUI().run()
    return 0

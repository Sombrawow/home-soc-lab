#!/usr/bin/env python3
"""F5 · Genera configs/dashboards/panel-riesgo.ndjson (objetos guardados de Wazuh Dashboard).

Clasificación (ADR-007): riesgo según rule.level → Baja 3–6, Media 7–10, Alta 11–13, Crítica 14–15;
criticidad del activo en la etiqueta de agente agent.labels.criticidad.

No exporta el patrón de índice: referencia el existente con id "wazuh-alerts-*" (comprobado en .kibana
el 2026-12-02) para no sobrescribir el de Wazuh al importar.

Uso: python scripts/generar-panel-riesgo.py
"""
import json
from pathlib import Path

INDEX_ID = "wazuh-alerts-*"
OSD_VERSION = "2.19.6"
SALIDA = Path(__file__).resolve().parent.parent / "configs" / "dashboards" / "panel-riesgo.ndjson"

RIESGOS = [
    ("Baja (3–6)", "rule.level >= 3 and rule.level <= 6"),
    ("Media (7–10)", "rule.level >= 7 and rule.level <= 10"),
    ("Alta (11–13)", "rule.level >= 11 and rule.level <= 13"),
    ("Crítica (14–15)", "rule.level >= 14"),
]

REF_INDEX = {"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": INDEX_ID}


def search_source(query=""):
    return json.dumps({
        "query": {"query": query, "language": "kuery"},
        "filter": [],
        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
    })


def agg_count():
    return {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": "Alertas"}}


def agg_riesgo(agg_id, schema):
    return {
        "id": agg_id, "enabled": True, "type": "filters", "schema": schema,
        "params": {"filters": [{"input": {"query": q, "language": "kuery"}, "label": l} for l, q in RIESGOS],
                   # En el heatmap (OSD 2.19.6) no cambia el título del eje X, que sigue siendo "filters".
                   "customLabel": "Riesgo"},
    }


def visualizacion(vid, titulo, vis_state, references=None, query=""):
    vis_state["title"] = titulo
    return {
        "id": vid, "type": "visualization",
        "attributes": {
            "title": titulo, "description": "", "version": 1, "uiStateJSON": "{}",
            "visState": json.dumps(vis_state, ensure_ascii=False),
            "kibanaSavedObjectMeta": {"searchSourceJSON": search_source(query)},
        },
        "references": references if references is not None else [REF_INDEX],
        "migrationVersion": {"visualization": "7.10.0"},
    }


# 1. Filtros por equipo y criticidad (input controls)
controles = visualizacion(
    "soc-f5-filtros", "SOC F5 · Filtros (equipo y criticidad)",
    {
        "type": "input_control_vis", "aggs": [],
        "params": {
            "controls": [
                {"id": "1", "fieldName": "agent.name", "parent": "", "label": "Equipo", "type": "list",
                 "options": {"type": "terms", "multiselect": True, "dynamicOptions": True, "size": 10, "order": "desc"},
                 "indexPatternRefName": "control_0_index_pattern"},
                {"id": "2", "fieldName": "agent.labels.criticidad", "parent": "", "label": "Criticidad del activo",
                 "type": "list",
                 "options": {"type": "terms", "multiselect": True, "dynamicOptions": True, "size": 5, "order": "desc"},
                 "indexPatternRefName": "control_1_index_pattern"},
            ],
            "updateFiltersOnChange": True, "useTimeFilter": True, "pinFilters": False,
        },
    },
    references=[
        {"name": "control_0_index_pattern", "type": "index-pattern", "id": INDEX_ID},
        {"name": "control_1_index_pattern", "type": "index-pattern", "id": INDEX_ID},
    ],
)
# input_control_vis no usa searchSource con índice
controles["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"] = json.dumps(
    {"query": {"query": "", "language": "kuery"}, "filter": []})

# 2. Recuento por nivel de riesgo
recuento = visualizacion(
    "soc-f5-recuento", "SOC F5 · Alertas por nivel de riesgo",
    {
        "type": "metric",
        "aggs": [agg_count(), agg_riesgo("2", "group")],
        "params": {
            "addTooltip": True, "addLegend": False, "type": "metric",
            "metric": {
                "percentageMode": False, "useRanges": False, "colorSchema": "Green to Red",
                "metricColorMode": "None", "colorsRange": [{"from": 0, "to": 10000}],
                "labels": {"show": True}, "invertColors": False,
                "style": {"bgFill": "#000", "bgColor": False, "labelColor": False, "subText": "", "fontSize": 36},
            },
        },
    },
)

# 3. Matriz riesgo × criticidad del activo
matriz = visualizacion(
    "soc-f5-matriz", "SOC F5 · Matriz riesgo × criticidad del activo",
    {
        "type": "heatmap",
        "aggs": [
            agg_count(),
            agg_riesgo("2", "segment"),
            {"id": "3", "enabled": True, "type": "terms", "schema": "group",
             "params": {"field": "agent.labels.criticidad", "size": 5, "order": "desc", "orderBy": "1",
                        "otherBucket": False, "otherBucketLabel": "Otras",
                        "missingBucket": True, "missingBucketLabel": "sin etiqueta",
                        "customLabel": "Criticidad del activo"}},
        ],
        "params": {
            # Sin leyenda: cada celda muestra su recuento (valueAxes.labels.show).
            "type": "heatmap", "addTooltip": True, "addLegend": False, "enableHover": False,
            "legendPosition": "right", "times": [], "colorsNumber": 4, "colorSchema": "Reds",
            "setColorRange": False, "colorsRange": [], "invertColors": False, "percentageMode": False,
            "valueAxes": [{"show": False, "id": "ValueAxis-1", "type": "value",
                           "scale": {"type": "linear", "defaultYExtents": False},
                           "labels": {"show": True, "rotate": 0, "overwriteColor": False, "color": "black"}}],
        },
    },
)

# 4. Evolución temporal por nivel de riesgo
evolucion = visualizacion(
    "soc-f5-evolucion", "SOC F5 · Evolución temporal por riesgo",
    {
        "type": "histogram",
        "aggs": [
            agg_count(),
            {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment",
             "params": {"field": "timestamp", "useNormalizedOpenSearchInterval": True, "interval": "auto",
                        "drop_partials": False, "min_doc_count": 1, "extended_bounds": {},
                        "customLabel": "Fecha"}},
            agg_riesgo("3", "group"),
        ],
        "params": {
            "type": "histogram", "grid": {"categoryLines": False},
            "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom", "show": True,
                              "style": {}, "scale": {"type": "linear"},
                              "labels": {"show": True, "filter": True, "truncate": 100}, "title": {}}],
            "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left",
                           "show": True, "style": {}, "scale": {"type": "linear", "mode": "normal"},
                           "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                           "title": {"text": "Alertas"}}],
            "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked",
                              "data": {"label": "Alertas", "id": "1"}, "valueAxis": "ValueAxis-1",
                              "drawLinesBetweenPoints": True, "lineWidth": 2, "showCircles": True}],
            "addTooltip": True, "addLegend": True, "legendPosition": "right", "times": [],
            "addTimeMarker": False, "labels": {"show": False},
            "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"},
        },
    },
)

# 5. Tabla de alertas ordenada por riesgo (rule.level) y fecha
tabla = {
    "id": "soc-f5-tabla", "type": "search",
    "attributes": {
        "title": "SOC F5 · Alertas por riesgo y fecha", "description": "", "hits": 0, "version": 1,
        "columns": ["agent.name", "agent.labels.criticidad", "rule.level", "rule.id",
                    "rule.description", "rule.mitre.id", "rule.mitre.tactic"],
        "sort": [["rule.level", "desc"], ["timestamp", "desc"]],
        "kibanaSavedObjectMeta": {"searchSourceJSON": search_source("rule.level >= 3")},
    },
    "references": [REF_INDEX],
    "migrationVersion": {"search": "7.9.3"},
}

# Dashboard (rejilla de 48 columnas)
paneles = [
    (controles, "visualization", {"x": 0, "y": 0, "w": 48, "h": 6}),
    (recuento, "visualization", {"x": 0, "y": 6, "w": 24, "h": 12}),
    (matriz, "visualization", {"x": 24, "y": 6, "w": 24, "h": 12}),
    (evolucion, "visualization", {"x": 0, "y": 18, "w": 48, "h": 14}),
    (tabla, "search", {"x": 0, "y": 32, "w": 48, "h": 22}),
]
panels_json, refs = [], []
for n, (obj, tipo, grid) in enumerate(paneles):
    i = str(n + 1)
    panels_json.append({"version": OSD_VERSION, "gridData": {**grid, "i": i}, "panelIndex": i,
                        "embeddableConfig": {}, "panelRefName": f"panel_{n}"})
    refs.append({"name": f"panel_{n}", "type": tipo, "id": obj["id"]})

dashboard = {
    "id": "soc-f5-panel-riesgo", "type": "dashboard",
    "attributes": {
        "title": "SOC F5 · Panel de alertas por riesgo",
        "description": "Riesgo por rule.level (Baja 3–6, Media 7–10, Alta 11–13, Crítica 14–15) y "
                       "criticidad del activo por agent.labels.criticidad. Ver ADR-007.",
        "hits": 0, "version": 1, "timeRestore": True, "timeFrom": "now-7d", "timeTo": "now",
        "refreshInterval": {"pause": True, "value": 0},
        "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}),
        "panelsJSON": json.dumps(panels_json),
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
            {"query": {"query": "", "language": "kuery"}, "filter": []})},
    },
    "references": refs,
    "migrationVersion": {"dashboard": "7.9.3"},
}

SALIDA.parent.mkdir(parents=True, exist_ok=True)
objetos = [obj for obj, _, _ in paneles] + [dashboard]
SALIDA.write_text("".join(json.dumps(o, ensure_ascii=False) + "\n" for o in objetos), encoding="utf-8", newline="\n")
print(f"{len(objetos)} objetos -> {SALIDA}")

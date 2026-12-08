#!/usr/bin/env python3
"""F5 · Generates configs/dashboards/risk-dashboard.ndjson (Wazuh Dashboard saved objects).

Classification (ADR-007): risk by rule.level → Low 3–6, Medium 7–10, High 11–13, Critical 14–15;
asset criticality in the agent label agent.labels.criticidad (Spanish for "criticality"; values
alta/media/baja = high/medium/low, kept as deployed).

It does not export the index pattern: it references the existing one with id "wazuh-alerts-*" (checked in
.kibana on 2026-12-02) so as not to overwrite Wazuh's when importing.

The saved-object ids (soc-f5-*, soc-f5-panel-riesgo) are kept from the original Spanish version so that
re-importing overwrites the objects already in the dashboard instead of creating duplicates.

Usage: python scripts/generate-risk-dashboard.py
"""
import json
from pathlib import Path

INDEX_ID = "wazuh-alerts-*"
OSD_VERSION = "2.19.6"
OUTPUT = Path(__file__).resolve().parent.parent / "configs" / "dashboards" / "risk-dashboard.ndjson"

RISKS = [
    ("Low (3–6)", "rule.level >= 3 and rule.level <= 6"),
    ("Medium (7–10)", "rule.level >= 7 and rule.level <= 10"),
    ("High (11–13)", "rule.level >= 11 and rule.level <= 13"),
    ("Critical (14–15)", "rule.level >= 14"),
]

REF_INDEX = {"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": INDEX_ID}


def search_source(query=""):
    return json.dumps({
        "query": {"query": query, "language": "kuery"},
        "filter": [],
        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
    })


def agg_count():
    return {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": "Alerts"}}


def agg_risk(agg_id, schema):
    return {
        "id": agg_id, "enabled": True, "type": "filters", "schema": schema,
        "params": {"filters": [{"input": {"query": q, "language": "kuery"}, "label": l} for l, q in RISKS],
                   # In the heatmap (OSD 2.19.6) it does not change the X axis title, which stays "filters".
                   "customLabel": "Risk"},
    }


def visualization(vid, title, vis_state, references=None, query=""):
    vis_state["title"] = title
    return {
        "id": vid, "type": "visualization",
        "attributes": {
            "title": title, "description": "", "version": 1, "uiStateJSON": "{}",
            "visState": json.dumps(vis_state, ensure_ascii=False),
            "kibanaSavedObjectMeta": {"searchSourceJSON": search_source(query)},
        },
        "references": references if references is not None else [REF_INDEX],
        "migrationVersion": {"visualization": "7.10.0"},
    }


# 1. Filters by machine and criticality (input controls)
controls = visualization(
    "soc-f5-filtros", "SOC F5 · Filters (machine and criticality)",
    {
        "type": "input_control_vis", "aggs": [],
        "params": {
            "controls": [
                {"id": "1", "fieldName": "agent.name", "parent": "", "label": "Machine", "type": "list",
                 "options": {"type": "terms", "multiselect": True, "dynamicOptions": True, "size": 10, "order": "desc"},
                 "indexPatternRefName": "control_0_index_pattern"},
                {"id": "2", "fieldName": "agent.labels.criticidad", "parent": "", "label": "Asset criticality",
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
# input_control_vis does not use a searchSource with an index
controls["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"] = json.dumps(
    {"query": {"query": "", "language": "kuery"}, "filter": []})

# 2. Count by risk level
count = visualization(
    "soc-f5-recuento", "SOC F5 · Alerts by risk level",
    {
        "type": "metric",
        "aggs": [agg_count(), agg_risk("2", "group")],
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

# 3. Risk × asset criticality matrix
matrix = visualization(
    "soc-f5-matriz", "SOC F5 · Risk × asset criticality matrix",
    {
        "type": "heatmap",
        "aggs": [
            agg_count(),
            agg_risk("2", "segment"),
            {"id": "3", "enabled": True, "type": "terms", "schema": "group",
             "params": {"field": "agent.labels.criticidad", "size": 5, "order": "desc", "orderBy": "1",
                        "otherBucket": False, "otherBucketLabel": "Other",
                        "missingBucket": True, "missingBucketLabel": "no label",
                        "customLabel": "Asset criticality"}},
        ],
        "params": {
            # No legend: each cell shows its count (valueAxes.labels.show).
            "type": "heatmap", "addTooltip": True, "addLegend": False, "enableHover": False,
            "legendPosition": "right", "times": [], "colorsNumber": 4, "colorSchema": "Reds",
            "setColorRange": False, "colorsRange": [], "invertColors": False, "percentageMode": False,
            "valueAxes": [{"show": False, "id": "ValueAxis-1", "type": "value",
                           "scale": {"type": "linear", "defaultYExtents": False},
                           "labels": {"show": True, "rotate": 0, "overwriteColor": False, "color": "black"}}],
        },
    },
)

# 4. Evolution over time by risk level
evolution = visualization(
    "soc-f5-evolucion", "SOC F5 · Evolution over time by risk",
    {
        "type": "histogram",
        "aggs": [
            agg_count(),
            {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment",
             "params": {"field": "timestamp", "useNormalizedOpenSearchInterval": True, "interval": "auto",
                        "drop_partials": False, "min_doc_count": 1, "extended_bounds": {},
                        "customLabel": "Date"}},
            agg_risk("3", "group"),
        ],
        "params": {
            "type": "histogram", "grid": {"categoryLines": False},
            "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom", "show": True,
                              "style": {}, "scale": {"type": "linear"},
                              "labels": {"show": True, "filter": True, "truncate": 100}, "title": {}}],
            "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left",
                           "show": True, "style": {}, "scale": {"type": "linear", "mode": "normal"},
                           "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                           "title": {"text": "Alerts"}}],
            "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked",
                              "data": {"label": "Alerts", "id": "1"}, "valueAxis": "ValueAxis-1",
                              "drawLinesBetweenPoints": True, "lineWidth": 2, "showCircles": True}],
            "addTooltip": True, "addLegend": True, "legendPosition": "right", "times": [],
            "addTimeMarker": False, "labels": {"show": False},
            "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"},
        },
    },
)

# 5. Alert table sorted by risk (rule.level) and date
table = {
    "id": "soc-f5-tabla", "type": "search",
    "attributes": {
        "title": "SOC F5 · Alerts by risk and date", "description": "", "hits": 0, "version": 1,
        "columns": ["agent.name", "agent.labels.criticidad", "rule.level", "rule.id",
                    "rule.description", "rule.mitre.id", "rule.mitre.tactic"],
        "sort": [["rule.level", "desc"], ["timestamp", "desc"]],
        "kibanaSavedObjectMeta": {"searchSourceJSON": search_source("rule.level >= 3")},
    },
    "references": [REF_INDEX],
    "migrationVersion": {"search": "7.9.3"},
}

# Dashboard (48-column grid)
panels = [
    (controls, "visualization", {"x": 0, "y": 0, "w": 48, "h": 6}),
    (count, "visualization", {"x": 0, "y": 6, "w": 24, "h": 12}),
    (matrix, "visualization", {"x": 24, "y": 6, "w": 24, "h": 12}),
    (evolution, "visualization", {"x": 0, "y": 18, "w": 48, "h": 14}),
    (table, "search", {"x": 0, "y": 32, "w": 48, "h": 22}),
]
panels_json, refs = [], []
for n, (obj, obj_type, grid) in enumerate(panels):
    i = str(n + 1)
    panels_json.append({"version": OSD_VERSION, "gridData": {**grid, "i": i}, "panelIndex": i,
                        "embeddableConfig": {}, "panelRefName": f"panel_{n}"})
    refs.append({"name": f"panel_{n}", "type": obj_type, "id": obj["id"]})

dashboard = {
    "id": "soc-f5-panel-riesgo", "type": "dashboard",
    "attributes": {
        "title": "SOC F5 · Risk-based alert dashboard",
        "description": "Risk by rule.level (Low 3–6, Medium 7–10, High 11–13, Critical 14–15) and "
                       "asset criticality by agent.labels.criticidad. See ADR-007.",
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

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
objects = [obj for obj, _, _ in panels] + [dashboard]
OUTPUT.write_text("".join(json.dumps(o, ensure_ascii=False) + "\n" for o in objects), encoding="utf-8", newline="\n")
print(f"{len(objects)} objects -> {OUTPUT}")

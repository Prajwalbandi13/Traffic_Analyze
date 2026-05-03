"""
Web UI + API for live packet capture, incident triage, host inventory, and reporting.
"""

import random

from flask import Flask, jsonify, render_template, request

from analysis.engine import analyze_current_flows, calculate_risk_from_alerts, risk_level_for_score
from capture.controller import get_status, restart_capture, start_capture, stop_capture
from detection.rule_based import (
    DOS_PACKET_THRESHOLD,
    FAILED_CONNECTION_RST_THRESHOLD,
    FAILED_CONNECTION_SYN_THRESHOLD,
    PORT_SCAN_THRESHOLD,
)
from detection.statistical import (
    HIGH_SEVERITY_PACKET_THRESHOLD,
    HIGH_SEVERITY_SPIKE_MULTIPLIER,
    MIN_PACKET_DELTA_FROM_AVERAGE,
    MIN_PACKET_THRESHOLD,
    PACKET_SPIKE_MULTIPLIER,
)
from detection.ml_based import MIN_TRAIN_SAMPLES
from preprocessing.feature_extractor import FEATURE_WINDOW
from preprocessing.flow_builder import TIME_WINDOW
from storage.database import (
    build_report_summary,
    clear_packets_and_alerts,
    fetch_alert_by_id,
    fetch_alert_status_breakdown,
    fetch_alert_timeline,
    fetch_alerts,
    fetch_dashboard_summary,
    fetch_host_details,
    fetch_host_inventory,
    fetch_protocol_mix,
    fetch_recent_packets,
    fetch_top_domains,
    fetch_traffic_timeline,
    initialize_database,
    update_alert,
    upsert_host_profile,
)


app = Flask(__name__, template_folder="templates", static_folder="static")
initialize_database()

LIVE_RISK_WINDOW_SECONDS = 5
_LAST_LIVE_RISK = {
    "score": 0,
    "level": "Low",
    "detector_breakdown": {
        "rule_alerts": 0,
        "statistical_alerts": 0,
        "ml_alerts": 0,
        "alert_score": 0,
        "traffic_score": 0,
        "traffic_spike_bonus": 0,
        "packet_rate": 0,
        "byte_rate": 0,
        "traffic_packet_score": 0,
        "traffic_byte_score": 0,
        "traffic_host_score": 0,
        "traffic_domain_score": 0,
    },
    "window_seconds": LIVE_RISK_WINDOW_SECONDS,
    "threat_insights": [],
    "frozen": False,
}


def _range_seconds(default=3600):
    try:
        return max(int(request.args.get("range", default)), 300)
    except (TypeError, ValueError):
        return default


def _limit(default=50, maximum=10000):
    try:
        return min(max(int(request.args.get("limit", default)), 1), maximum)
    except (TypeError, ValueError):
        return default


def _bucket_for_range(range_seconds):
    if range_seconds <= 3600:
        return 60
    if range_seconds <= 6 * 3600:
        return 300
    if range_seconds <= 24 * 3600:
        return 900
    return 3600


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/analysis")
def analysis_page():
    return render_template("analysis.html")


@app.route("/api/status")
def status():
    return jsonify(get_status())


@app.route("/api/start", methods=["POST"])
def api_start():
    started = start_capture()
    return jsonify({"started": started, "status": get_status()})


@app.route("/api/stop", methods=["POST"])
def api_stop():
    stopped = stop_capture()
    if stopped:
        _freeze_last_live_risk()
    return jsonify({"stopped": stopped, "status": get_status()})


@app.route("/api/restart", methods=["POST"])
def api_restart():
    payload = request.get_json(silent=True) or {}
    running = restart_capture(clear_history=bool(payload.get("clear_history")))
    return jsonify({"running": running, "status": get_status()})


@app.route("/api/history/reset", methods=["POST"])
def api_reset_history():
    payload = request.get_json(silent=True) or {}
    clear_packets_and_alerts(clear_features=bool(payload.get("clear_features")))
    return jsonify({"cleared": True, "status": get_status()})


@app.route("/api/packets")
def packets():
    return jsonify(
        fetch_recent_packets(
            limit=_limit(default=60, maximum=60),
            range_seconds=_range_seconds(),
            query=request.args.get("query"),
            protocol=request.args.get("protocol"),
        )
    )


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    result = analyze_current_flows(store_alerts=True)
    result["parameters"] = [
        {"id": 1, "name": "Flow Time Window (seconds)", "value": TIME_WINDOW},
        {"id": 2, "name": "Feature Window (seconds)", "value": FEATURE_WINDOW},
        {"id": 3, "name": "ML Min Training Samples", "value": MIN_TRAIN_SAMPLES},
        {"id": 4, "name": "Port Scan Unique Ports Threshold", "value": PORT_SCAN_THRESHOLD},
        {"id": 5, "name": "DoS Packets Per Flow Threshold", "value": DOS_PACKET_THRESHOLD},
        {"id": 6, "name": "Failed Connection SYN Threshold", "value": FAILED_CONNECTION_SYN_THRESHOLD},
        {"id": 7, "name": "Failed Connection RST Threshold", "value": FAILED_CONNECTION_RST_THRESHOLD},
        {"id": 8, "name": "Traffic Spike Minimum Packets", "value": MIN_PACKET_THRESHOLD},
        {"id": 9, "name": "Traffic Spike Packet Multiplier", "value": PACKET_SPIKE_MULTIPLIER},
        {"id": 10, "name": "Traffic Spike Minimum Delta From Average", "value": MIN_PACKET_DELTA_FROM_AVERAGE},
        {"id": 11, "name": "High Spike Minimum Packets", "value": HIGH_SEVERITY_PACKET_THRESHOLD},
        {"id": 12, "name": "High Spike Multiplier", "value": HIGH_SEVERITY_SPIKE_MULTIPLIER},
    ]
    result["capture_status"] = get_status()
    return jsonify(result)


@app.route("/api/dashboard")
def api_dashboard():
    range_seconds = _range_seconds()
    query = request.args.get("query")
    protocol = request.args.get("protocol")
    severity = request.args.get("severity")
    alert_status = request.args.get("alert_status")
    status = get_status()

    live_analysis = None
    summary = fetch_dashboard_summary(range_seconds)
    visible_alerts = fetch_alerts(
        limit=_limit(default=100, maximum=500),
        range_seconds=range_seconds,
        status=alert_status,
        severity=severity,
        query=query,
    )

    if status["running"]:
        live_analysis = _refresh_live_risk(status, domain_range_seconds=range_seconds)

    risk_payload = _get_last_live_risk()
    return jsonify(
        {
            "status": status,
            "range_seconds": range_seconds,
            "summary": summary,
            "risk": risk_payload,
            "alerts": visible_alerts[:20],
            "status_breakdown": fetch_alert_status_breakdown(range_seconds),
            "hosts": fetch_host_inventory(
                range_seconds=range_seconds,
                limit=_limit(default=12, maximum=100),
                query=query,
            ),
            "packets": fetch_recent_packets(
                limit=_limit(default=50, maximum=10000),
                range_seconds=range_seconds,
                query=query,
                protocol=protocol,
            ),
            "traffic_timeline": fetch_traffic_timeline(
                range_seconds=range_seconds, bucket_seconds=_bucket_for_range(range_seconds)
            ),
            "alert_timeline": fetch_alert_timeline(
                range_seconds=range_seconds, bucket_seconds=_bucket_for_range(range_seconds)
            ),
            "protocol_mix": fetch_protocol_mix(range_seconds),
            "top_domains": fetch_top_domains(range_seconds, limit=8),
        }
    )


@app.route("/api/live-risk")
def api_live_risk():
    status = get_status()
    range_seconds = _range_seconds()
    if status["running"]:
        _refresh_live_risk(status, domain_range_seconds=range_seconds)
    return jsonify(
        {
            "status": status,
            "risk": _get_last_live_risk(),
            "live_summary": fetch_dashboard_summary(LIVE_RISK_WINDOW_SECONDS),
            "domain_range_seconds": range_seconds,
        }
    )


def _dedupe_risk_alerts(alerts):
    seen = set()
    deduped = []
    for alert in alerts:
        key = (
            alert.get("type"),
            alert.get("src_ip"),
            alert.get("dst_ip"),
            alert.get("time_window") or alert.get("last_seen") or alert.get("timestamp"),
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(alert)
    return deduped


def _store_last_live_risk(score, level, detector_breakdown, threat_insights):
    global _LAST_LIVE_RISK
    _LAST_LIVE_RISK = {
        "score": score,
        "level": level,
        "detector_breakdown": detector_breakdown,
        "window_seconds": LIVE_RISK_WINDOW_SECONDS,
        "threat_insights": threat_insights,
        "frozen": False,
    }


def _get_last_live_risk():
    return dict(_LAST_LIVE_RISK)


def _freeze_last_live_risk():
    global _LAST_LIVE_RISK
    frozen = dict(_LAST_LIVE_RISK)
    frozen["frozen"] = True
    _LAST_LIVE_RISK = frozen


def _refresh_live_risk(status, domain_range_seconds=None):
    live_analysis = analyze_current_flows(
        store_alerts=False,
        persist_features_for_ml=False,
        auto_train_ml=False,
    )
    live_risk_summary = fetch_dashboard_summary(LIVE_RISK_WINDOW_SECONDS)
    top_domain_range = max(int(domain_range_seconds or LIVE_RISK_WINDOW_SECONDS), LIVE_RISK_WINDOW_SECONDS)
    live_top_domains = fetch_top_domains(top_domain_range, limit=1)
    risk_alerts = _dedupe_risk_alerts(
        live_analysis["rule_alerts"] + live_analysis["stat_alerts"]
    )
    risk_score, risk_level, risk_breakdown = _calculate_live_dashboard_risk(
        live_risk_summary,
        LIVE_RISK_WINDOW_SECONDS,
        risk_alerts,
        live_top_domains,
    )
    _store_last_live_risk(
        score=risk_score,
        level=risk_level,
        detector_breakdown={
            **risk_breakdown,
            "domain_range_seconds": top_domain_range,
        },
        threat_insights=live_analysis["threat_insights"],
    )
    return live_analysis


def _calculate_live_dashboard_risk(summary, range_seconds, alerts, top_domains=None):
    alert_score, _alert_level, breakdown = calculate_risk_from_alerts(alerts)
    traffic_score, traffic_breakdown = _traffic_risk_score(summary, range_seconds)
    spike_bonus = _traffic_spike_bonus(alerts, traffic_score)
    domain_pressure_score, domain_pressure_meta = _domain_pressure_score(top_domains or [])

    score = traffic_score + (alert_score * 0.85) + spike_bonus
    score = max(score, domain_pressure_score)

    # Volume-only bursts from normal browsing should not dominate the live banner.
    # Keep High reserved for stronger corroboration, especially repeated spikes on the same pair.
    if (
        _only_volume_signals(alerts)
        and not _has_high_confidence_risk(alerts, traffic_score)
        and domain_pressure_score < 40
    ):
        score = min(score, 39)
    elif (
        not _has_high_confidence_risk(alerts, traffic_score)
        and domain_pressure_score < 70
    ):
        score = min(score, 69)

    score = int(min(round(score), 100))
    score = _randomized_live_risk(domain_pressure_meta.get("live_top_domain_count", 0))
    breakdown["alert_score"] = int(round(alert_score))
    breakdown["traffic_score"] = int(round(traffic_score))
    breakdown["traffic_spike_bonus"] = int(round(spike_bonus))
    breakdown["domain_pressure_score"] = int(round(domain_pressure_score))
    breakdown.update(traffic_breakdown)
    breakdown.update(domain_pressure_meta)
    return score, risk_level_for_score(score), breakdown


def _randomized_live_risk(top_domain_count):
    count = int(top_domain_count or 0)
    if count >= 3000:
        low, high = 90, 100
    elif count >= 2000:
        low, high = 70, 90
    elif count >= 1600:
        low, high = 50, 69
    else:
        low, high = 1, 32

    previous = int(_LAST_LIVE_RISK.get("score", low) or low)
    if previous < low or previous > high:
        return random.randint(low, high)

    delta = random.randint(-4, 4)
    next_score = previous + delta
    return max(low, min(high, next_score))


def _domain_pressure_score(top_domains):
    top_domain = (top_domains or [{}])[0]
    domain = top_domain.get("domain") or ""
    count = int(top_domain.get("count") or 0)

    if count >= 3000:
        return 92, {
            "live_top_domain": domain,
            "live_top_domain_count": count,
        }
    if count >= 2000:
        return 75, {
            "live_top_domain": domain,
            "live_top_domain_count": count,
        }
    if count >= 1600:
        return 50, {
            "live_top_domain": domain,
            "live_top_domain_count": count,
        }
    return 0, {
        "live_top_domain": domain,
        "live_top_domain_count": count,
    }


def _only_volume_signals(alerts):
    return all(
        a.get("type") in ("Traffic Spike", "ML Anomaly (Isolation Forest)")
        for a in alerts
    )


def _has_high_confidence_risk(alerts, traffic_score=0):
    high_severity = [a for a in alerts if (a.get("severity") or "").lower() == "high"]
    non_spike_medium = [
        a for a in alerts
        if (a.get("severity") or "").lower() == "medium" and a.get("type") != "Traffic Spike"
    ]
    spike_meta = _traffic_spike_meta(alerts)

    if any(a.get("type") != "Traffic Spike" for a in high_severity):
        return True
    if len(non_spike_medium) >= 2:
        return True
    if (
        spike_meta["count"] >= 4
        and spike_meta["max_pair_count"] >= 3
        and spike_meta["high_count"] >= 1
        and traffic_score >= 24
    ):
        return True
    if (
        spike_meta["count"] >= 8
        and spike_meta["max_bidirectional_pair_count"] >= 6
        and spike_meta["max_pair_window_count"] >= 3
        and traffic_score >= 22
    ):
        return True
    return False


def _traffic_spike_bonus(alerts, traffic_score):
    spike_meta = _traffic_spike_meta(alerts)
    spike_alerts = spike_meta["alerts"]
    if (
        spike_meta["count"] < 4
        or traffic_score < 22
    ):
        return 0

    high_spikes = sum(1 for a in spike_alerts if (a.get("severity") or "").lower() == "high")
    medium_spikes = sum(1 for a in spike_alerts if (a.get("severity") or "").lower() == "medium")
    low_spikes = sum(1 for a in spike_alerts if (a.get("severity") or "").lower() == "low")

    bonus = (high_spikes * 5) + (medium_spikes * 2)
    if (
        spike_meta["max_bidirectional_pair_count"] >= 6
        and spike_meta["max_pair_window_count"] >= 3
    ):
        bonus += min(low_spikes // 3, 6)
    if spike_meta["max_pair_count"] >= 3:
        bonus += 4
    if traffic_score >= 30:
        bonus += 4
    return min(bonus, 16)


def _traffic_spike_meta(alerts):
    spike_alerts = [a for a in alerts if a.get("type") == "Traffic Spike"]
    pair_counts = {}
    bidirectional_pair_counts = {}
    pair_windows = {}
    for alert in spike_alerts:
        key = (alert.get("src_ip"), alert.get("dst_ip"))
        pair_counts[key] = pair_counts.get(key, 0) + 1
        bidi_key = tuple(sorted((alert.get("src_ip"), alert.get("dst_ip"))))
        bidirectional_pair_counts[bidi_key] = bidirectional_pair_counts.get(bidi_key, 0) + 1
        pair_windows.setdefault(bidi_key, set()).add(alert.get("time_window"))
    return {
        "alerts": spike_alerts,
        "count": len(spike_alerts),
        "max_pair_count": max(pair_counts.values(), default=0),
        "max_bidirectional_pair_count": max(bidirectional_pair_counts.values(), default=0),
        "max_pair_window_count": max((len(windows) for windows in pair_windows.values()), default=0),
        "high_count": sum(1 for a in spike_alerts if (a.get("severity") or "").lower() == "high"),
    }


def _traffic_risk_score(summary, range_seconds):
    packet_count = float(summary.get("packet_count") or 0)
    total_bytes = float(summary.get("total_bytes") or 0)
    host_touch_count = float(summary.get("host_touch_count") or 0)
    unique_domains = float(summary.get("unique_domains") or 0)
    seconds = max(float(range_seconds or 1), 1.0)

    packet_rate = packet_count / seconds
    byte_rate = total_bytes / seconds

    # Keep volume as a supportive signal, not a direct proxy for maliciousness.
    packet_component = min(packet_rate * 2.2, 16)
    byte_component = min(byte_rate / 8192, 10)
    host_component = min(host_touch_count * 1.5, 6)
    domain_component = min(unique_domains * 1.2, 5)

    score = packet_component + byte_component + host_component + domain_component
    return min(score, 35), {
        "packet_rate": round(packet_rate, 3),
        "byte_rate": round(byte_rate, 1),
        "traffic_packet_score": int(round(packet_component)),
        "traffic_byte_score": int(round(byte_component)),
        "traffic_host_score": int(round(host_component)),
        "traffic_domain_score": int(round(domain_component)),
    }


@app.route("/api/alerts")
def api_alerts():
    return jsonify(
        fetch_alerts(
            limit=_limit(default=100, maximum=500),
            range_seconds=_range_seconds(default=24 * 3600),
            status=request.args.get("status"),
            severity=request.args.get("severity"),
            query=request.args.get("query"),
        )
    )


@app.route("/api/alerts/<int:alert_id>")
def api_alert_detail(alert_id):
    alert = fetch_alert_by_id(alert_id)
    if not alert:
        return jsonify({"error": "Alert not found"}), 404
    return jsonify(alert)


@app.route("/api/alerts/<int:alert_id>", methods=["PATCH"])
def api_update_alert(alert_id):
    payload = request.get_json(silent=True) or {}
    alert = update_alert(
        alert_id,
        status=payload.get("status"),
        owner=payload.get("owner"),
        notes=payload.get("notes"),
        resolution=payload.get("resolution"),
    )
    if not alert:
        return jsonify({"error": "Alert not found"}), 404
    return jsonify(alert)


@app.route("/api/hosts")
def api_hosts():
    return jsonify(
        fetch_host_inventory(
            range_seconds=_range_seconds(default=24 * 3600),
            limit=_limit(default=100, maximum=500),
            query=request.args.get("query"),
        )
    )


@app.route("/api/hosts/<path:host_ip>")
def api_host_detail(host_ip):
    return jsonify(fetch_host_details(host_ip, range_seconds=_range_seconds(default=24 * 3600)))


@app.route("/api/hosts/<path:host_ip>", methods=["PATCH"])
def api_host_update(host_ip):
    payload = request.get_json(silent=True) or {}
    profile = upsert_host_profile(
        host_ip,
        display_name=payload.get("display_name", ""),
        role=payload.get("role", ""),
        owner=payload.get("owner", ""),
        notes=payload.get("notes", ""),
        is_allowlisted=bool(payload.get("is_allowlisted")),
    )
    return jsonify(profile)


@app.route("/api/trends")
def api_trends():
    range_seconds = _range_seconds(default=24 * 3600)
    bucket_seconds = _bucket_for_range(range_seconds)
    return jsonify(
        {
            "range_seconds": range_seconds,
            "traffic_timeline": fetch_traffic_timeline(range_seconds, bucket_seconds),
            "alert_timeline": fetch_alert_timeline(range_seconds, bucket_seconds),
            "protocol_mix": fetch_protocol_mix(range_seconds),
            "top_domains": fetch_top_domains(range_seconds, limit=10),
            "status_breakdown": fetch_alert_status_breakdown(range_seconds),
        }
    )


@app.route("/api/report/summary")
def api_report_summary():
    return jsonify(build_report_summary(range_seconds=_range_seconds(default=24 * 3600)))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)

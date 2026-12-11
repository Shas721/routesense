from datetime import datetime, timezone
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional
import urllib.error
import urllib.request

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ryu_controller import database as ryu_db
from ryu_controller.config import RYU_CONTROL_HOST, RYU_CONTROL_PORT

logger = logging.getLogger("routesense.backend.mitigation")


def get_ryu_db_path() -> Path:
    env_path = os.getenv("ROUTESENSE_RYU_DB_PATH")
    if env_path:
        return Path(env_path)
    return ROOT_DIR / "ryu_controller" / "routesense.db"


def _notify_ryu(path: str, payload: Optional[Dict[str, Any]] = None) -> None:
    """Best-effort HTTP notification to the Ryu controller; SQLite state remains source of truth."""
    base_url = os.getenv(
        "ROUTESENSE_RYU_CONTROL_URL",
        f"http://{RYU_CONTROL_HOST}:{RYU_CONTROL_PORT}",
    ).rstrip("/")
    url = f"{base_url}{path}"
    data = json.dumps(payload or {}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=0.75):
            pass
    except (urllib.error.URLError, TimeoutError, OSError):
        # Ryu may not be running locally or uses SQLite polling fallback; safe to ignore.
        logger.debug("Ryu control notification to %s skipped (controller unreachable).", url)


def _is_recent_timestamp(ts_str: Optional[str], max_age_sec: float = 15.0) -> bool:
    """Return True if an ISO timestamp is within max_age_sec of current UTC time."""
    if not ts_str:
        return False
    try:
        parsed = datetime.fromisoformat(str(ts_str).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - parsed).total_seconds()
        return age <= max_age_sec
    except ValueError:
        return False


class MitigationService:
    """Backend facade over RouteSense mitigation state stored in ryu_controller/routesense.db."""

    def get_config(self) -> Dict[str, Any]:
        return ryu_db.get_mitigation_config(db_path=get_ryu_db_path())

    def update_config(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        updated = ryu_db.update_mitigation_config(updates, db_path=get_ryu_db_path())
        _notify_ryu("/routesense/mitigation/reload", updated)
        return updated

    def get_history(self, limit: int = 100) -> List[Dict[str, Any]]:
        return ryu_db.get_mitigation_history(limit=limit, db_path=get_ryu_db_path())

    def get_blocked_flows(self) -> List[Dict[str, Any]]:
        return ryu_db.get_active_blocked_flows(db_path=get_ryu_db_path())

    def unblock_flow(self, flow_id: int) -> Optional[Dict[str, Any]]:
        db_path = get_ryu_db_path()
        result = ryu_db.request_flow_unblock(flow_id=flow_id, db_path=db_path)
        if result is None:
            return None
        if result.get("unblock_requested"):
            _notify_ryu("/routesense/mitigation/unblock", {"flow_id": flow_id, "flow_key": result["flow_key"]})
            # Re-read in case Ryu HTTP handler already finalized the unblock
            refreshed = ryu_db.get_active_blocked_flows(db_path=db_path)
            for row in refreshed:
                if row["id"] == flow_id:
                    return row
            # Otherwise fetch the finalized row
            conn = ryu_db.get_connection(db_path=db_path)
            cur = conn.cursor()
            cur.execute("SELECT * FROM blocked_flows WHERE id = ?", (flow_id,))
            final_row = cur.fetchone()
            conn.close()
            if final_row is not None:
                return dict(final_row)
        return result

    def get_stats(self) -> Dict[str, Any]:
        return ryu_db.get_mitigation_stats(db_path=get_ryu_db_path())

    def _unblock_all_active_rules(self, db_path: Path) -> None:
        for b in ryu_db.get_active_blocked_flows(db_path=db_path):
            if b.get("status") == "Blocked":
                ryu_db.request_flow_unblock(flow_id=b["id"], db_path=db_path)
                _notify_ryu(
                    "/routesense/mitigation/unblock",
                    {"flow_id": b["id"], "flow_key": b["flow_key"]},
                )

    def recover_topology(self) -> Dict[str, Any]:
        db_path = get_ryu_db_path()
        self._unblock_all_active_rules(db_path)
        return ryu_db.recover_topology(db_path=db_path)

    def reset_all_state(self) -> Dict[str, Any]:
        db_path = get_ryu_db_path()
        self._unblock_all_active_rules(db_path)
        return ryu_db.reset_all_state(db_path=db_path)

    def get_topology_state(self) -> Dict[str, Any]:
        db_path = get_ryu_db_path()
        snapshot = ryu_db.get_topology_snapshot(db_path=db_path)
        all_recent_events = [dict(r) for r in ryu_db.get_recent_events(limit=200, db_path=db_path)]
        raw_events = all_recent_events[:50]
        active_blocks = ryu_db.get_active_blocked_flows(db_path=db_path)
        history = ryu_db.get_mitigation_history(limit=20, db_path=db_path)
        stats = ryu_db.get_mitigation_stats(db_path=db_path)
        config = ryu_db.get_mitigation_config(db_path=db_path)

        # Switches
        raw_switches = snapshot["switches"]
        if raw_switches:
            switches = [
                {
                    "id": f"s{idx + 1}",
                    "label": f"Open vSwitch (s{idx + 1})",
                    "dpid": str(sw["dpid"]),
                    "status": sw["status"],
                    "updated_at": sw["updated_at"],
                }
                for idx, sw in enumerate(raw_switches)
            ]
        elif raw_events or active_blocks:
            switches = [
                {
                    "id": "s1",
                    "label": "Open vSwitch (s1)",
                    "dpid": "1",
                    "status": "connected",
                    "updated_at": raw_events[0]["timestamp"] if raw_events else None,
                }
            ]
        else:
            switches = [
                {
                    "id": "s1",
                    "label": "Open vSwitch (s1)",
                    "dpid": "1",
                    "status": "standby",
                    "updated_at": None,
                }
            ]

        ryu_connected = any(sw["status"] == "connected" for sw in switches)

        # Latest event timestamp per host IP for recovery verification (scan 200 rows)
        latest_host_event_ts: Dict[str, str] = {}
        for ev in all_recent_events:
            ts = ev.get("timestamp") or ""
            for col in ("src_ip", "dst_ip"):
                ip = ev.get(col)
                if ip and (ip not in latest_host_event_ts or ts > latest_host_event_ts[ip]):
                    latest_host_event_ts[ip] = ts

        # Active blocks indexed by source IP
        confirmed_blocks = [b for b in active_blocks if b.get("status") == "Blocked"]
        proposed_blocks = [b for b in active_blocks if b.get("status") == "Proposed"]

        def is_host_wide(block: Dict[str, Any]) -> bool:
            return (
                int(block.get("src_port") or 0) == 0
                and int(block.get("dst_port") or 0) == 0
                and int(block.get("protocol") or 0) == 0
            )

        annotated_blocks = []
        for b in active_blocks:
            hw = is_host_wide(b)
            if b["status"] == "Blocked":
                block_state = "HOST ISOLATED" if hw else "FLOW BLOCKED"
            else:
                block_state = "DRY-RUN PROPOSED"
            annotated_blocks.append(
                {
                    **b,
                    "scope": "host_wide" if hw else "five_tuple",
                    "block_state": block_state,
                }
            )

        # Recently released active-mode blocks (to verify post-expiry recovery)
        recently_released_by_ip: Dict[str, Dict[str, Any]] = {}
        for rel in snapshot.get("recently_released", []):
            src_ip = rel.get("src_ip")
            if src_ip and src_ip not in recently_released_by_ip:
                recently_released_by_ip[src_ip] = rel

        # Latest distinct flows from recent detection events
        latest_by_flow: Dict[str, Dict[str, Any]] = {}
        for ev in raw_events:
            fkey = ev.get("flow_key") or f"{ev.get('src_ip') or ev.get('source_mac')}->{ev.get('dst_ip') or ev.get('destination_mac')}"
            if fkey not in latest_by_flow:
                latest_by_flow[fkey] = ev

        recent_flow_list = list(latest_by_flow.values())
        recovery_events: List[Dict[str, Any]] = []

        # Build host entries
        hosts = []
        links = []
        default_dpid = switches[0]["dpid"] if switches else "1"
        default_switch_id = switches[0]["id"] if switches else "s1"

        for idx, h in enumerate(snapshot["hosts"]):
            ip = h["ip"]
            last_octet = ip.split(".")[-1] if "." in ip else str(idx + 1)
            label = f"h{last_octet}" if last_octet.isdigit() else f"h{idx + 1}"

            host_blocks = [b for b in annotated_blocks if b["src_ip"] == ip and b["status"] == "Blocked"]
            host_proposals = [b for b in annotated_blocks if b["src_ip"] == ip and b["status"] == "Proposed"]
            has_host_wide_block = any(b["scope"] == "host_wide" for b in host_blocks)
            has_flow_block = any(b["scope"] == "five_tuple" for b in host_blocks)

            # Traffic metrics for this host from latest distinct flows
            host_flows = [
                f for f in recent_flow_list
                if f.get("src_ip") == ip or f.get("dst_ip") == ip
            ]
            pps = sum(float(f.get("packets_per_sec") or 0.0) for f in host_flows)
            bps = sum(float(f.get("bytes_per_sec") or 0.0) for f in host_flows)
            tot_pkts = sum(int(f.get("total_packets") or 0) for f in host_flows)
            tot_bytes = sum(int(f.get("total_bytes") or 0) for f in host_flows)

            has_outbound = any(f.get("src_ip") == ip for f in host_flows)
            has_inbound = any(f.get("dst_ip") == ip for f in host_flows)
            direction = (
                "bidirectional"
                if (has_outbound and has_inbound)
                else ("outbound" if has_outbound else ("inbound" if has_inbound else "idle"))
            )

            # Attack / Anomaly check from latest events involving this host as source
            # Only highlight unblocked hosts while the threat/anomaly event is fresh (<= 15s)
            outbound_attacks = [
                f for f in host_flows
                if f.get("src_ip") == ip
                and f.get("detection") == "ATTACK"
                and _is_recent_timestamp(f.get("timestamp"), max_age_sec=15.0)
            ]
            outbound_anomalies = [
                f for f in host_flows
                if f.get("src_ip") == ip
                and f.get("detection") == "ANOMALY"
                and _is_recent_timestamp(f.get("timestamp"), max_age_sec=15.0)
            ]

            # Recovery verification check
            rel = recently_released_by_ip.get(ip)
            verifying_recovery = False
            if not host_blocks and rel and rel.get("unblocked_at"):
                last_ev_ts = latest_host_event_ts.get(ip, "")
                if last_ev_ts > rel["unblocked_at"]:
                    recovery_events.append(
                        {
                            "host_ip": ip,
                            "host_label": label,
                            "flow_key": rel["flow_key"],
                            "unblocked_at": rel["unblocked_at"],
                            "recovered_at": last_ev_ts,
                            "status": "recovered",
                            "message": f"Host {label} ({ip}) traffic verified after block expiry/unblock.",
                        }
                    )
                else:
                    verifying_recovery = True

            if has_host_wide_block:
                host_status = "host_isolated"
                link_status = "host_isolated"
            elif has_flow_block:
                host_status = "flow_blocked"
                link_status = "flow_blocked"
            elif verifying_recovery:
                host_status = "verifying_recovery"
                link_status = "verifying_recovery"
            elif outbound_attacks:
                host_status = "attacking"
                link_status = "attack"
            elif outbound_anomalies or host_proposals:
                host_status = "suspicious"
                link_status = "suspicious"
            else:
                host_status = "connected"
                link_status = "normal"

            hosts.append(
                {
                    "id": label,
                    "label": label,
                    "ip": ip,
                    "mac": h.get("mac") or "",
                    "switch_dpid": str(h.get("dpid") or default_dpid),
                    "port_no": int(h.get("port_no") or (idx + 1)),
                    "status": host_status,
                    "last_seen": h.get("last_seen"),
                    "active_blocks_count": len(host_blocks),
                    "proposed_blocks_count": len(host_proposals),
                    "blocked_flows": host_blocks + host_proposals,
                }
            )

            links.append(
                {
                    "id": f"{default_switch_id}-{label}",
                    "source": default_switch_id,
                    "target": label,
                    "host_ip": ip,
                    "status": link_status,
                    "packets_per_sec": round(pps, 2),
                    "bytes_per_sec": round(bps, 2),
                    "total_packets": tot_pkts,
                    "total_bytes": tot_bytes,
                    "flow_count": len(host_flows),
                    "direction": direction,
                }
            )

        isolated_count = sum(1 for h in hosts if h["status"] == "host_isolated")
        flow_blocked_count = sum(1 for h in hosts if h["status"] == "flow_blocked")
        connected_hosts_count = sum(
            1 for h in hosts if h["status"] not in ("host_isolated", "disconnected", "verifying_recovery")
        )
        connected_switches_count = sum(1 for sw in switches if sw["status"] == "connected")
        active_attacks = sum(
            1 for f in recent_flow_list if f.get("detection") in ("ATTACK", "ANOMALY")
        )
        current_traffic_bytes = sum(int(f.get("total_bytes") or 0) for f in recent_flow_list)

        formatted_events = []
        for ev in raw_events[:15]:
            det = ev.get("detection", "BENIGN")
            overall_status = (
                "ANOMALY_DETECTED"
                if det == "ANOMALY"
                else ("ATTACK_DETECTED" if det == "ATTACK" else "NORMAL")
            )
            dur_us = float(ev.get("duration_us") or 0.0)
            formatted_events.append(
                {
                    "id": ev["id"],
                    "timestamp": ev["timestamp"],
                    "total_packets": float(ev["total_packets"]),
                    "total_bytes": float(ev["total_bytes"]),
                    "duration_us": dur_us,
                    "duration_s": dur_us / 1_000_000,
                    "packets_per_sec": float(ev["packets_per_sec"]),
                    "bytes_per_sec": float(ev["bytes_per_sec"]),
                    "avg_packet_size": float(ev["avg_packet_size"]),
                    "rf_prediction_class": ev["rf_prediction"],
                    "rf_confidence": float(ev["rf_confidence"]) if ev.get("rf_confidence") is not None else None,
                    "anomaly_score": float(ev["anomaly_score"]),
                    "anomaly_threshold": float(ev["anomaly_threshold"]),
                    "is_anomaly": det == "ANOMALY",
                    "overall_status": overall_status,
                    "is_simulated": False,
                    "src_ip": ev.get("src_ip") or "",
                    "dst_ip": ev.get("dst_ip") or "",
                    "src_port": ev.get("src_port") or 0,
                    "dst_port": ev.get("dst_port") or 0,
                    "protocol": ev.get("protocol") or 0,
                    "protocol_name": ev.get("protocol_name") or "",
                    "flow_key": ev.get("flow_key") or "",
                }
            )

        return {
            "ryu_connected": ryu_connected,
            "controller": {
                "name": "Ryu SDN Controller",
                "endpoint": "127.0.0.1:6653",
                "status": "connected" if ryu_connected else "standby",
            },
            "switches": switches,
            "hosts": hosts,
            "links": links,
            "active_blocks": annotated_blocks,
            "recent_events": formatted_events,
            "recent_mitigations": history,
            "recovery_events": recovery_events,
            "stats": {
                "total_devices": 1 + len(switches) + len(hosts),
                "connected_devices": (1 if ryu_connected else 0) + connected_switches_count + connected_hosts_count,
                "isolated_devices": isolated_count,
                "flow_blocked_devices": flow_blocked_count,
                "active_attacks": active_attacks,
                "total_monitored_flows": len(recent_flow_list),
                "current_traffic_volume_bytes": current_traffic_bytes,
                "mitigation_enabled": config["mitigation_enabled"],
                "dry_run": config["dry_run"],
                "total_attacks_detected": stats["total_attacks_detected"],
                "total_mitigation_actions": stats["total_mitigation_actions"],
                "active_blocked_count": len(confirmed_blocks),
                "proposed_active_count": len(proposed_blocks),
            },
        }

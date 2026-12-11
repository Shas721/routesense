# ============================================================
# RouteSense Database
# ============================================================

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import sqlite3

try:
    from .config import (
        BLOCK_DURATION_SECONDS,
        CONSECUTIVE_ATTACK_WINDOWS,
        DEFAULT_DRY_RUN_MODE,
        DEFAULT_MITIGATION_ENABLED,
        REQUIRE_ANOMALY_SUPPORT,
        RF_CONFIDENCE_THRESHOLD,
    )
except ImportError:
    from config import (
        BLOCK_DURATION_SECONDS,
        CONSECUTIVE_ATTACK_WINDOWS,
        DEFAULT_DRY_RUN_MODE,
        DEFAULT_MITIGATION_ENABLED,
        REQUIRE_ANOMALY_SUPPORT,
        RF_CONFIDENCE_THRESHOLD,
    )


DEFAULT_DATABASE_PATH = Path(__file__).resolve().parent / "routesense.db"


def resolve_database_path(db_path=None) -> Path:
    if db_path is not None:
        return Path(db_path)
    env_path = os.getenv("ROUTESENSE_RYU_DB_PATH")
    if env_path:
        return Path(env_path)
    return DEFAULT_DATABASE_PATH


def _utc_now_naive(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc).replace(tzinfo=None)
    if now.tzinfo is not None:
        return now.astimezone(timezone.utc).replace(tzinfo=None)
    return now


def _format_ts(dt: datetime | None = None) -> str:
    return _utc_now_naive(dt).isoformat(timespec="seconds")


def get_connection(db_path=None):
    path = resolve_database_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(
        path,
        check_same_thread=False,
        timeout=10.0,
    )
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL;")
    return connection


def _ensure_column(cursor, table_name, column_name, column_def):
    cursor.execute(f"PRAGMA table_info({table_name})")
    existing = {row["name"] for row in cursor.fetchall()}
    if column_name not in existing:
        cursor.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_def}")


def initialize_database(db_path=None):
    connection = get_connection(db_path)
    cursor = connection.cursor()

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS detection_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source_mac TEXT NOT NULL,
            destination_mac TEXT NOT NULL,
            src_ip TEXT DEFAULT '',
            dst_ip TEXT DEFAULT '',
            src_port INTEGER DEFAULT 0,
            dst_port INTEGER DEFAULT 0,
            protocol INTEGER DEFAULT 0,
            protocol_name TEXT DEFAULT '',
            flow_key TEXT DEFAULT '',
            total_packets INTEGER NOT NULL,
            total_bytes INTEGER NOT NULL,
            duration_us REAL NOT NULL,
            packets_per_sec REAL NOT NULL,
            bytes_per_sec REAL NOT NULL,
            avg_packet_size REAL NOT NULL,
            rf_prediction TEXT NOT NULL,
            rf_confidence REAL NOT NULL,
            anomaly_score REAL NOT NULL,
            anomaly_threshold REAL NOT NULL,
            detection TEXT NOT NULL
        )
        """
    )

    # Migrate older detection_events tables safely if they already exist
    for col, col_def in (
        ("src_ip", "TEXT DEFAULT ''"),
        ("dst_ip", "TEXT DEFAULT ''"),
        ("src_port", "INTEGER DEFAULT 0"),
        ("dst_port", "INTEGER DEFAULT 0"),
        ("protocol", "INTEGER DEFAULT 0"),
        ("protocol_name", "TEXT DEFAULT ''"),
        ("flow_key", "TEXT DEFAULT ''"),
    ):
        _ensure_column(cursor, "detection_events", col, col_def)

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS mitigation_config (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            mitigation_enabled INTEGER NOT NULL,
            dry_run INTEGER NOT NULL,
            rf_confidence_threshold REAL NOT NULL,
            consecutive_windows INTEGER NOT NULL,
            block_duration_sec INTEGER NOT NULL,
            require_anomaly_support INTEGER NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )

    cursor.execute(
        """
        INSERT OR IGNORE INTO mitigation_config (
            id,
            mitigation_enabled,
            dry_run,
            rf_confidence_threshold,
            consecutive_windows,
            block_duration_sec,
            require_anomaly_support,
            updated_at
        )
        VALUES (1, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            1 if DEFAULT_MITIGATION_ENABLED else 0,
            1 if DEFAULT_DRY_RUN_MODE else 0,
            float(RF_CONFIDENCE_THRESHOLD),
            int(CONSECUTIVE_ATTACK_WINDOWS),
            int(BLOCK_DURATION_SECONDS),
            1 if REQUIRE_ANOMALY_SUPPORT else 0,
            _format_ts(),
        ),
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS mitigation_actions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            flow_key TEXT NOT NULL,
            canonical_key TEXT NOT NULL,
            src_ip TEXT NOT NULL,
            dst_ip TEXT NOT NULL,
            src_port INTEGER NOT NULL,
            dst_port INTEGER NOT NULL,
            protocol INTEGER NOT NULL,
            protocol_name TEXT NOT NULL,
            source_mac TEXT DEFAULT '',
            destination_mac TEXT DEFAULT '',
            attack_type TEXT NOT NULL,
            detection_type TEXT NOT NULL,
            rf_confidence REAL NOT NULL,
            anomaly_score REAL NOT NULL,
            if_supported INTEGER NOT NULL,
            consecutive_hits INTEGER NOT NULL,
            mode TEXT NOT NULL,
            result TEXT NOT NULL,
            action TEXT NOT NULL,
            reason TEXT NOT NULL,
            block_duration_sec INTEGER NOT NULL,
            expires_at TEXT,
            dpid TEXT DEFAULT ''
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS blocked_flows (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            flow_key TEXT NOT NULL UNIQUE,
            canonical_key TEXT NOT NULL,
            src_ip TEXT NOT NULL,
            dst_ip TEXT NOT NULL,
            src_port INTEGER NOT NULL,
            dst_port INTEGER NOT NULL,
            protocol INTEGER NOT NULL,
            protocol_name TEXT NOT NULL,
            source_mac TEXT DEFAULT '',
            destination_mac TEXT DEFAULT '',
            attack_type TEXT NOT NULL,
            rf_confidence REAL NOT NULL,
            anomaly_score REAL NOT NULL,
            mode TEXT NOT NULL,
            status TEXT NOT NULL,
            dpid TEXT DEFAULT '',
            cookie INTEGER DEFAULT 0,
            created_at TEXT NOT NULL,
            expires_at TEXT,
            unblocked_at TEXT,
            unblock_requested INTEGER NOT NULL DEFAULT 0
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS topology_switches (
            dpid TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS topology_hosts (
            ip TEXT PRIMARY KEY,
            mac TEXT NOT NULL,
            dpid TEXT NOT NULL,
            port_no INTEGER NOT NULL,
            last_seen TEXT NOT NULL
        )
        """
    )

    connection.commit()
    connection.close()


def insert_detection_event(
    source_mac,
    destination_mac,
    total_packets,
    total_bytes,
    duration_us,
    packets_per_sec,
    bytes_per_sec,
    avg_packet_size,
    rf_prediction,
    rf_confidence,
    anomaly_score,
    anomaly_threshold,
    detection,
    src_ip="",
    dst_ip="",
    src_port=0,
    dst_port=0,
    protocol=0,
    protocol_name="",
    flow_key="",
    db_path=None,
):
    connection = get_connection(db_path)
    cursor = connection.cursor()

    cursor.execute(
        """
        INSERT INTO detection_events (
            timestamp,
            source_mac,
            destination_mac,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            protocol_name,
            flow_key,
            total_packets,
            total_bytes,
            duration_us,
            packets_per_sec,
            bytes_per_sec,
            avg_packet_size,
            rf_prediction,
            rf_confidence,
            anomaly_score,
            anomaly_threshold,
            detection
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            _format_ts(),
            source_mac,
            destination_mac,
            src_ip,
            dst_ip,
            int(src_port),
            int(dst_port),
            int(protocol),
            protocol_name,
            flow_key,
            total_packets,
            total_bytes,
            duration_us,
            packets_per_sec,
            bytes_per_sec,
            avg_packet_size,
            rf_prediction,
            rf_confidence,
            anomaly_score,
            anomaly_threshold,
            detection,
        ),
    )

    connection.commit()
    connection.close()


def get_recent_events(limit=100, db_path=None):
    connection = get_connection(db_path)
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT *
        FROM detection_events
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    )

    rows = cursor.fetchall()
    connection.close()
    return rows


# ============================================================
# Mitigation Configuration
# ============================================================

def _row_to_config(row) -> dict:
    return {
        "mitigation_enabled": bool(row["mitigation_enabled"]),
        "dry_run": bool(row["dry_run"]),
        "rf_confidence_threshold": float(row["rf_confidence_threshold"]),
        "consecutive_windows": int(row["consecutive_windows"]),
        "block_duration_sec": int(row["block_duration_sec"]),
        "require_anomaly_support": bool(row["require_anomaly_support"]),
        "updated_at": row["updated_at"],
    }


def get_mitigation_config(db_path=None) -> dict:
    initialize_database(db_path)
    connection = get_connection(db_path)
    cursor = connection.cursor()
    cursor.execute("SELECT * FROM mitigation_config WHERE id = 1")
    row = cursor.fetchone()
    connection.close()
    return _row_to_config(row)


def update_mitigation_config(updates: dict, db_path=None) -> dict:
    initialize_database(db_path)
    current = get_mitigation_config(db_path)

    merged = {
        "mitigation_enabled": current["mitigation_enabled"],
        "dry_run": current["dry_run"],
        "rf_confidence_threshold": current["rf_confidence_threshold"],
        "consecutive_windows": current["consecutive_windows"],
        "block_duration_sec": current["block_duration_sec"],
        "require_anomaly_support": current["require_anomaly_support"],
    }
    for key, val in updates.items():
        if val is not None and key in merged:
            merged[key] = val

    if not (0.0 <= float(merged["rf_confidence_threshold"]) <= 1.0):
        raise ValueError("rf_confidence_threshold must be between 0.0 and 1.0")
    if int(merged["consecutive_windows"]) < 1:
        raise ValueError("consecutive_windows must be >= 1")
    if int(merged["block_duration_sec"]) < 1:
        raise ValueError("block_duration_sec must be >= 1")

    connection = get_connection(db_path)
    cursor = connection.cursor()
    cursor.execute(
        """
        UPDATE mitigation_config
        SET
            mitigation_enabled = ?,
            dry_run = ?,
            rf_confidence_threshold = ?,
            consecutive_windows = ?,
            block_duration_sec = ?,
            require_anomaly_support = ?,
            updated_at = ?
        WHERE id = 1
        """,
        (
            1 if merged["mitigation_enabled"] else 0,
            1 if merged["dry_run"] else 0,
            float(merged["rf_confidence_threshold"]),
            int(merged["consecutive_windows"]),
            int(merged["block_duration_sec"]),
            1 if merged["require_anomaly_support"] else 0,
            _format_ts(),
        ),
    )
    connection.commit()
    connection.close()
    return get_mitigation_config(db_path)


# ============================================================
# Mitigation Actions & Blocked Flows
# ============================================================

def insert_mitigation_action(
    flow_key: str,
    canonical_key: str,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    protocol: int,
    protocol_name: str,
    attack_type: str,
    detection_type: str,
    rf_confidence: float,
    anomaly_score: float,
    if_supported: bool,
    consecutive_hits: int,
    mode: str,
    result: str,
    action: str,
    reason: str,
    block_duration_sec: int,
    expires_at: str | None = None,
    source_mac: str = "",
    destination_mac: str = "",
    dpid: str = "",
    now: datetime | None = None,
    db_path=None,
) -> int:
    initialize_database(db_path)
    connection = get_connection(db_path)
    cursor = connection.cursor()
    cursor.execute(
        """
        INSERT INTO mitigation_actions (
            timestamp,
            flow_key,
            canonical_key,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            protocol_name,
            source_mac,
            destination_mac,
            attack_type,
            detection_type,
            rf_confidence,
            anomaly_score,
            if_supported,
            consecutive_hits,
            mode,
            result,
            action,
            reason,
            block_duration_sec,
            expires_at,
            dpid
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            _format_ts(now),
            flow_key,
            canonical_key,
            src_ip,
            dst_ip,
            int(src_port),
            int(dst_port),
            int(protocol),
            protocol_name,
            source_mac,
            destination_mac,
            attack_type,
            detection_type,
            float(rf_confidence),
            float(anomaly_score),
            1 if if_supported else 0,
            int(consecutive_hits),
            mode,
            result,
            action,
            reason,
            int(block_duration_sec),
            expires_at,
            str(dpid or ""),
        ),
    )
    action_id = cursor.lastrowid
    connection.commit()
    connection.close()
    return int(action_id)


def upsert_blocked_flow(
    flow_key: str,
    canonical_key: str,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    protocol: int,
    protocol_name: str,
    attack_type: str,
    rf_confidence: float,
    anomaly_score: float,
    mode: str,
    status: str,
    block_duration_sec: int,
    source_mac: str = "",
    destination_mac: str = "",
    dpid: str = "",
    cookie: int = 0,
    now: datetime | None = None,
    db_path=None,
) -> int:
    initialize_database(db_path)
    current = _utc_now_naive(now)
    created_at = _format_ts(current)
    expires_at = (
        None
        if int(block_duration_sec) <= 0
        else _format_ts(current + timedelta(seconds=int(block_duration_sec)))
    )

    connection = get_connection(db_path)
    cursor = connection.cursor()
    cursor.execute(
        """
        INSERT INTO blocked_flows (
            flow_key,
            canonical_key,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            protocol_name,
            source_mac,
            destination_mac,
            attack_type,
            rf_confidence,
            anomaly_score,
            mode,
            status,
            dpid,
            cookie,
            created_at,
            expires_at,
            unblocked_at,
            unblock_requested
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0)
        ON CONFLICT(flow_key) DO UPDATE SET
            canonical_key = excluded.canonical_key,
            src_ip = excluded.src_ip,
            dst_ip = excluded.dst_ip,
            src_port = excluded.src_port,
            dst_port = excluded.dst_port,
            protocol = excluded.protocol,
            protocol_name = excluded.protocol_name,
            source_mac = excluded.source_mac,
            destination_mac = excluded.destination_mac,
            attack_type = excluded.attack_type,
            rf_confidence = excluded.rf_confidence,
            anomaly_score = excluded.anomaly_score,
            mode = excluded.mode,
            status = excluded.status,
            dpid = excluded.dpid,
            cookie = excluded.cookie,
            created_at = excluded.created_at,
            expires_at = excluded.expires_at,
            unblocked_at = NULL,
            unblock_requested = 0
        """,
        (
            flow_key,
            canonical_key,
            src_ip,
            dst_ip,
            int(src_port),
            int(dst_port),
            int(protocol),
            protocol_name,
            source_mac,
            destination_mac,
            attack_type,
            float(rf_confidence),
            float(anomaly_score),
            mode,
            status,
            str(dpid or ""),
            int(cookie),
            created_at,
            expires_at,
        ),
    )
    cursor.execute("SELECT id FROM blocked_flows WHERE flow_key = ?", (flow_key,))
    row = cursor.fetchone()
    connection.commit()
    connection.close()
    return int(row["id"])


def expire_blocked_flows(now: datetime | None = None, db_path=None) -> list[dict]:
    initialize_database(db_path)
    now_str = _format_ts(now)
    connection = get_connection(db_path)
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT *
        FROM blocked_flows
        WHERE status IN ('Blocked', 'Proposed')
          AND expires_at IS NOT NULL
          AND expires_at <= ?
        """,
        (now_str,),
    )
    expired_rows = [dict(row) for row in cursor.fetchall()]

    for row in expired_rows:
        cursor.execute(
            """
            UPDATE blocked_flows
            SET status = 'Expired', unblocked_at = ?, unblock_requested = 0
            WHERE id = ?
            """,
            (now_str, row["id"]),
        )
        cursor.execute(
            """
            INSERT INTO mitigation_actions (
                timestamp, flow_key, canonical_key, src_ip, dst_ip,
                src_port, dst_port, protocol, protocol_name,
                source_mac, destination_mac, attack_type, detection_type,
                rf_confidence, anomaly_score, if_supported, consecutive_hits,
                mode, result, action, reason, block_duration_sec, expires_at, dpid
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now_str,
                row["flow_key"],
                row["canonical_key"],
                row["src_ip"],
                row["dst_ip"],
                row["src_port"],
                row["dst_port"],
                row["protocol"],
                row["protocol_name"],
                row["source_mac"],
                row["destination_mac"],
                row["attack_type"],
                "ATTACK",
                row["rf_confidence"],
                row["anomaly_score"],
                0,
                0,
                row["mode"],
                "Unblocked",
                "EXPIRE",
                "Temporary mitigation rule expired automatically.",
                0,
                row["expires_at"],
                row["dpid"],
            ),
        )

    connection.commit()
    connection.close()
    return expired_rows


def get_active_blocked_flows(now: datetime | None = None, db_path=None) -> list[dict]:
    expire_blocked_flows(now=now, db_path=db_path)
    connection = get_connection(db_path)
    cursor = connection.cursor()
    cursor.execute(
        """
        SELECT *
        FROM blocked_flows
        WHERE status IN ('Blocked', 'Proposed')
        ORDER BY id DESC
        """
    )
    rows = [dict(row) for row in cursor.fetchall()]
    connection.close()
    return rows


def get_pending_unblock_flows(db_path=None) -> list[dict]:
    initialize_database(db_path)
    connection = get_connection(db_path)
    cursor = connection.cursor()
    cursor.execute(
        """
        SELECT *
        FROM blocked_flows
        WHERE unblock_requested = 1
          AND status IN ('Blocked', 'Proposed')
        ORDER BY id ASC
        """
    )
    rows = [dict(row) for row in cursor.fetchall()]
    connection.close()
    return rows


def mark_flow_unblocked(
    flow_id: int | None = None,
    flow_key: str | None = None,
    reason: str = "Manually unblocked",
    now: datetime | None = None,
    db_path=None,
) -> dict | None:
    initialize_database(db_path)
    now_str = _format_ts(now)
    connection = get_connection(db_path)
    cursor = connection.cursor()

    if flow_id is not None:
        cursor.execute("SELECT * FROM blocked_flows WHERE id = ?", (int(flow_id),))
    elif flow_key is not None:
        cursor.execute("SELECT * FROM blocked_flows WHERE flow_key = ?", (flow_key,))
    else:
        connection.close()
        raise ValueError("Must provide flow_id or flow_key")

    row = cursor.fetchone()
    if row is None:
        connection.close()
        return None

    row_dict = dict(row)
    cursor.execute(
        """
        UPDATE blocked_flows
        SET status = 'Unblocked', unblocked_at = ?, unblock_requested = 0
        WHERE id = ?
        """,
        (now_str, row_dict["id"]),
    )

    cursor.execute(
        """
        INSERT INTO mitigation_actions (
            timestamp, flow_key, canonical_key, src_ip, dst_ip,
            src_port, dst_port, protocol, protocol_name,
            source_mac, destination_mac, attack_type, detection_type,
            rf_confidence, anomaly_score, if_supported, consecutive_hits,
            mode, result, action, reason, block_duration_sec, expires_at, dpid
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            now_str,
            row_dict["flow_key"],
            row_dict["canonical_key"],
            row_dict["src_ip"],
            row_dict["dst_ip"],
            row_dict["src_port"],
            row_dict["dst_port"],
            row_dict["protocol"],
            row_dict["protocol_name"],
            row_dict["source_mac"],
            row_dict["destination_mac"],
            row_dict["attack_type"],
            "ATTACK",
            row_dict["rf_confidence"],
            row_dict["anomaly_score"],
            0,
            0,
            row_dict["mode"],
            "Unblocked",
            "UNBLOCK",
            reason,
            0,
            row_dict["expires_at"],
            row_dict["dpid"],
        ),
    )

    cursor.execute("SELECT * FROM blocked_flows WHERE id = ?", (row_dict["id"],))
    updated = dict(cursor.fetchone())
    connection.commit()
    connection.close()
    return updated


def request_flow_unblock(
    flow_id: int | None = None,
    flow_key: str | None = None,
    now: datetime | None = None,
    db_path=None,
) -> dict | None:
    """Request unblocking via API. Dry-run entries unblock immediately; active ones queue OpenFlow removal."""
    initialize_database(db_path)
    connection = get_connection(db_path)
    cursor = connection.cursor()

    if flow_id is not None:
        cursor.execute("SELECT * FROM blocked_flows WHERE id = ?", (int(flow_id),))
    elif flow_key is not None:
        cursor.execute("SELECT * FROM blocked_flows WHERE flow_key = ?", (flow_key,))
    else:
        connection.close()
        raise ValueError("Must provide flow_id or flow_key")

    row = cursor.fetchone()
    if row is None:
        connection.close()
        return None

    row_dict = dict(row)
    if row_dict["status"] not in ("Blocked", "Proposed"):
        connection.close()
        return row_dict

    if row_dict["mode"] == "dry_run" or row_dict["status"] == "Proposed":
        connection.close()
        return mark_flow_unblocked(
            flow_id=row_dict["id"],
            reason="Manually cleared proposed mitigation (dry-run).",
            now=now,
            db_path=db_path,
        )

    cursor.execute(
        "UPDATE blocked_flows SET unblock_requested = 1 WHERE id = ?",
        (row_dict["id"],),
    )
    cursor.execute("SELECT * FROM blocked_flows WHERE id = ?", (row_dict["id"],))
    updated = dict(cursor.fetchone())
    connection.commit()
    connection.close()
    return updated


def get_mitigation_history(limit: int = 100, db_path=None) -> list[dict]:
    initialize_database(db_path)
    connection = get_connection(db_path)
    cursor = connection.cursor()
    cursor.execute(
        """
        SELECT *
        FROM mitigation_actions
        ORDER BY id DESC
        LIMIT ?
        """,
        (int(limit),),
    )
    rows = [dict(row) for row in cursor.fetchall()]
    connection.close()
    return rows


def get_mitigation_stats(now: datetime | None = None, db_path=None) -> dict:
    expire_blocked_flows(now=now, db_path=db_path)
    cfg = get_mitigation_config(db_path=db_path)
    connection = get_connection(db_path)
    cursor = connection.cursor()

    cursor.execute("SELECT COUNT(*) AS cnt FROM detection_events WHERE detection != 'BENIGN'")
    total_attacks_detected = int(cursor.fetchone()["cnt"])

    cursor.execute("SELECT COUNT(*) AS cnt FROM mitigation_actions")
    total_mitigation_actions = int(cursor.fetchone()["cnt"])

    cursor.execute(
        """
        SELECT result, COUNT(*) AS cnt
        FROM mitigation_actions
        GROUP BY result
        """
    )
    counts_by_result = {row["result"]: int(row["cnt"]) for row in cursor.fetchall()}

    cursor.execute("SELECT COUNT(*) AS cnt FROM blocked_flows WHERE status = 'Blocked'")
    active_blocked_count = int(cursor.fetchone()["cnt"])

    cursor.execute("SELECT COUNT(*) AS cnt FROM blocked_flows WHERE status = 'Proposed'")
    proposed_active_count = int(cursor.fetchone()["cnt"])

    connection.close()

    return {
        "total_attacks_detected": total_attacks_detected,
        "total_mitigation_actions": total_mitigation_actions,
        "active_blocked_count": active_blocked_count,
        "proposed_active_count": proposed_active_count,
        "proposed_count": counts_by_result.get("Proposed", 0),
        "blocked_count": counts_by_result.get("Blocked", 0),
        "failed_count": counts_by_result.get("Failed", 0),
        "unblocked_count": counts_by_result.get("Unblocked", 0),
        "mitigation_enabled": cfg["mitigation_enabled"],
        "dry_run": cfg["dry_run"],
    }


# ============================================================
# Topology Discovery Persistence
# ============================================================

def upsert_topology_switch(dpid, status: str = "connected", db_path=None):
    initialize_database(db_path)
    connection = get_connection(db_path)
    cursor = connection.cursor()
    cursor.execute(
        """
        INSERT INTO topology_switches (dpid, status, updated_at)
        VALUES (?, ?, ?)
        ON CONFLICT(dpid) DO UPDATE SET
            status = excluded.status,
            updated_at = excluded.updated_at
        """,
        (str(dpid), status, _format_ts()),
    )
    connection.commit()
    connection.close()


def upsert_topology_host(ip: str, mac: str, dpid, port_no: int, db_path=None):
    if not ip:
        return
    initialize_database(db_path)
    connection = get_connection(db_path)
    cursor = connection.cursor()
    cursor.execute(
        """
        INSERT INTO topology_hosts (ip, mac, dpid, port_no, last_seen)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(ip) DO UPDATE SET
            mac = excluded.mac,
            dpid = excluded.dpid,
            port_no = excluded.port_no,
            last_seen = excluded.last_seen
        """,
        (str(ip), str(mac or ""), str(dpid), int(port_no), _format_ts()),
    )
    connection.commit()
    connection.close()


def get_topology_snapshot(db_path=None) -> dict:
    initialize_database(db_path)
    connection = get_connection(db_path)
    cursor = connection.cursor()

    cursor.execute("SELECT dpid, status, updated_at FROM topology_switches ORDER BY dpid ASC")
    switches = [dict(row) for row in cursor.fetchall()]

    cursor.execute("SELECT ip, mac, dpid, port_no, last_seen FROM topology_hosts ORDER BY ip ASC")
    hosts_by_ip = {row["ip"]: dict(row) for row in cursor.fetchall()}

    # Backfill any hosts seen in detection_events if not yet in topology_hosts
    cursor.execute(
        """
        SELECT src_ip, dst_ip, source_mac, destination_mac, timestamp
        FROM detection_events
        WHERE src_ip != '' OR dst_ip != ''
        ORDER BY id DESC
        LIMIT 100
        """
    )
    for row in cursor.fetchall():
        for ip_col, mac_col in (("src_ip", "source_mac"), ("dst_ip", "destination_mac")):
            ip_val = row[ip_col]
            if ip_val and ip_val not in hosts_by_ip:
                hosts_by_ip[ip_val] = {
                    "ip": ip_val,
                    "mac": row[mac_col] or "",
                    "dpid": switches[0]["dpid"] if switches else "1",
                    "port_no": 0,
                    "last_seen": row["timestamp"],
                }

    cursor.execute(
        """
        SELECT *
        FROM blocked_flows
        WHERE status IN ('Expired', 'Unblocked')
          AND mode = 'active'
        ORDER BY id DESC
        LIMIT 20
        """
    )
    recently_released = [dict(row) for row in cursor.fetchall()]

    connection.close()
    return {
        "switches": switches,
        "hosts": list(hosts_by_ip.values()),
        "recently_released": recently_released,
    }


def count_host_confirmed_blocks(src_ip: str, db_path=None) -> int:
    """Return number of confirmed active blocks recorded for src_ip."""
    initialize_database(db_path)
    connection = get_connection(db_path)
    cursor = connection.cursor()
    cursor.execute(
        """
        SELECT COUNT(*) AS cnt
        FROM mitigation_actions
        WHERE src_ip = ?
          AND action IN ('BLOCK', 'HOST_ISOLATE')
          AND result = 'Blocked'
        """,
        (str(src_ip),),
    )
    row = cursor.fetchone()
    connection.close()
    return int(row["cnt"]) if row else 0


def recover_topology(db_path=None) -> dict:
    """Clear stale attack events and blocked_flows so discovered hosts return to normal CONNECTED state."""
    initialize_database(db_path)
    connection = get_connection(db_path)
    cursor = connection.cursor()

    cursor.execute("DELETE FROM detection_events")
    cleared_events = cursor.rowcount
    cursor.execute("DELETE FROM blocked_flows")
    cleared_blocks = cursor.rowcount

    connection.commit()
    connection.close()
    return {
        "status": "recovered",
        "cleared_events": cleared_events,
        "cleared_blocks": cleared_blocks,
    }


def reset_all_state(db_path=None) -> dict:
    """Reset all events, blocks, mitigation history, and discovered topology (preserves mitigation_config)."""
    initialize_database(db_path)
    connection = get_connection(db_path)
    cursor = connection.cursor()

    cursor.execute("DELETE FROM detection_events")
    cleared_events = cursor.rowcount
    cursor.execute("DELETE FROM blocked_flows")
    cleared_blocks = cursor.rowcount
    cursor.execute("DELETE FROM mitigation_actions")
    cleared_actions = cursor.rowcount
    cursor.execute("DELETE FROM topology_hosts")
    cleared_hosts = cursor.rowcount
    cursor.execute("DELETE FROM topology_switches")
    cleared_switches = cursor.rowcount

    connection.commit()
    connection.close()
    return {
        "status": "reset",
        "cleared_events": cleared_events,
        "cleared_blocks": cleared_blocks,
        "cleared_actions": cleared_actions,
        "cleared_hosts": cleared_hosts,
        "cleared_switches": cleared_switches,
    }

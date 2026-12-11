from datetime import datetime, timedelta, timezone
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from ryu.app import simple_switch_13
from ryu.controller import ofp_event
from ryu.controller.handler import DEAD_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib import hub
from ryu.lib.packet import ethernet, ether_types, ipv4, packet, tcp, udp
from ryu.ofproto import ofproto_v1_3

from config import (
    FLOW_FORWARD_PRIORITY,
    FLOW_IDLE_TIMEOUT,
    FLOW_L2_PRIORITY,
    FLOW_STATS_INTERVAL,
    REPEAT_OFFENDER_THRESHOLD,
)
from database import (
    count_host_confirmed_blocks,
    expire_blocked_flows,
    get_active_blocked_flows,
    get_mitigation_config,
    get_pending_unblock_flows,
    initialize_database,
    insert_detection_event,
    insert_mitigation_action,
    mark_flow_unblocked,
    upsert_blocked_flow,
    upsert_topology_host,
    upsert_topology_switch,
)
from feature_extractor import FeatureExtractor
from flow_collector import FlowCollector
from mitigation_engine import MitigationConfig, MitigationEngine
from ml_detector import MLDetector
from openflow_mitigator import OpenFlowMitigator


class RouteSenseController(simple_switch_13.SimpleSwitch13):

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(RouteSenseController, self).__init__(*args, **kwargs)

        # ----------------------------------------------------
        # Core RouteSense components
        # ----------------------------------------------------
        self.flow_collector = FlowCollector()
        self.feature_extractor = FeatureExtractor()
        self.ml_detector = MLDetector()

        # ----------------------------------------------------
        # Database & Mitigation Engine
        # ----------------------------------------------------
        initialize_database()
        db_cfg = get_mitigation_config()
        self.mitigation_engine = MitigationEngine(
            MitigationConfig(
                mitigation_enabled=db_cfg["mitigation_enabled"],
                dry_run=db_cfg["dry_run"],
                rf_confidence_threshold=db_cfg["rf_confidence_threshold"],
                consecutive_windows=db_cfg["consecutive_windows"],
                require_anomaly_support=db_cfg["require_anomaly_support"],
                block_duration_sec=db_cfg["block_duration_sec"],
            )
        )
        self.openflow_mitigator = OpenFlowMitigator()
        self._sync_active_mitigations_from_db()

        # ----------------------------------------------------
        # Connected switches
        # ----------------------------------------------------
        self.datapaths = {}

        # ----------------------------------------------------
        # Start monitoring thread
        # ----------------------------------------------------
        self.monitor_thread = hub.spawn(self._monitor)

        # ----------------------------------------------------
        # Startup logs
        # ----------------------------------------------------
        self.logger.info("RouteSense: Controller initialized")
        self.logger.info(
            "RouteSense ML: Random Forest loaded with %d classes",
            len(self.ml_detector.rf_classes),
        )
        self.logger.info(
            "RouteSense ML: Isolation Forest loaded, threshold=%.6f",
            self.ml_detector.if_threshold,
        )
        self.logger.info("RouteSense DB: SQLite database initialized")
        self.logger.info(
            "RouteSense Mitigation: enabled=%s | mode=%s | threshold=%.2f | windows=%d | duration=%ds",
            db_cfg["mitigation_enabled"],
            "DRY-RUN" if db_cfg["dry_run"] else "ACTIVE",
            db_cfg["rf_confidence_threshold"],
            db_cfg["consecutive_windows"],
            db_cfg["block_duration_sec"],
        )

    def _sync_active_mitigations_from_db(self):
        for row in get_active_blocked_flows():
            try:
                expires_at = None
                if row.get("expires_at"):
                    expires_at = datetime.fromisoformat(row["expires_at"]).replace(
                        tzinfo=timezone.utc
                    )
                self.mitigation_engine._active_flows[row["flow_key"]] = {
                    "flow_key": row["flow_key"],
                    "canonical_key": row["canonical_key"],
                    "src_ip": row["src_ip"],
                    "dst_ip": row["dst_ip"],
                    "src_port": int(row["src_port"]),
                    "dst_port": int(row["dst_port"]),
                    "protocol": int(row["protocol"]),
                    "protocol_name": row["protocol_name"],
                    "attack_type": row["attack_type"],
                    "mode": row["mode"],
                    "status": row["status"],
                    "expires_at": expires_at,
                }
            except Exception as exc:
                self.logger.warning("Failed to restore active mitigation %s: %s", row.get("flow_key"), exc)

    # ========================================================
    # Switch State
    # ========================================================

    @set_ev_cls(
        ofp_event.EventOFPStateChange,
        [MAIN_DISPATCHER, DEAD_DISPATCHER],
    )
    def state_change_handler(self, ev):
        datapath = ev.datapath

        if ev.state == MAIN_DISPATCHER:
            if datapath.id not in self.datapaths:
                self.datapaths[datapath.id] = datapath
                self.logger.info("RouteSense: Switch connected | DPID=%s", datapath.id)
                try:
                    upsert_topology_switch(datapath.id, "connected")
                except Exception as exc:
                    self.logger.debug("Topology switch upsert failed: %s", exc)

        elif ev.state == DEAD_DISPATCHER:
            if datapath.id in self.datapaths:
                del self.datapaths[datapath.id]
                self.logger.info("RouteSense: Switch disconnected | DPID=%s", datapath.id)
                try:
                    upsert_topology_switch(datapath.id, "disconnected")
                except Exception as exc:
                    self.logger.debug("Topology switch disconnect failed: %s", exc)

    # ========================================================
    # OpenFlow Flow Installation (5-Tuple IPv4 + L2 Fallback)
    # ========================================================

    def add_flow(
        self,
        datapath,
        priority,
        match,
        actions,
        buffer_id=None,
        idle_timeout=0,
        hard_timeout=0,
    ):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        kwargs = dict(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=inst,
            idle_timeout=int(idle_timeout),
            hard_timeout=int(hard_timeout),
        )
        if buffer_id is not None and buffer_id != ofproto.OFP_NO_BUFFER:
            kwargs["buffer_id"] = buffer_id

        mod = parser.OFPFlowMod(**kwargs)
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match["in_port"]

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]

        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        dst = eth.dst
        src = eth.src
        dpid = format(datapath.id, "d").zfill(16)
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port

        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        if out_port != ofproto.OFPP_FLOOD:
            ip_pkt = pkt.get_protocol(ipv4.ipv4)
            if ip_pkt is not None:
                try:
                    upsert_topology_host(ip_pkt.src, src, datapath.id, in_port)
                except Exception:
                    pass
                match_kwargs = {
                    "in_port": in_port,
                    "eth_type": ether_types.ETH_TYPE_IP,
                    "eth_src": src,
                    "eth_dst": dst,
                    "ipv4_src": ip_pkt.src,
                    "ipv4_dst": ip_pkt.dst,
                    "ip_proto": ip_pkt.proto,
                }
                if ip_pkt.proto == 6:
                    tcp_pkt = pkt.get_protocol(tcp.tcp)
                    if tcp_pkt is not None:
                        match_kwargs["tcp_src"] = tcp_pkt.src_port
                        match_kwargs["tcp_dst"] = tcp_pkt.dst_port
                elif ip_pkt.proto == 17:
                    udp_pkt = pkt.get_protocol(udp.udp)
                    if udp_pkt is not None:
                        match_kwargs["udp_src"] = udp_pkt.src_port
                        match_kwargs["udp_dst"] = udp_pkt.dst_port

                match = parser.OFPMatch(**match_kwargs)
                if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                    self.add_flow(
                        datapath,
                        FLOW_FORWARD_PRIORITY,
                        match,
                        actions,
                        buffer_id=msg.buffer_id,
                        idle_timeout=FLOW_IDLE_TIMEOUT,
                    )
                    return
                self.add_flow(
                    datapath,
                    FLOW_FORWARD_PRIORITY,
                    match,
                    actions,
                    idle_timeout=FLOW_IDLE_TIMEOUT,
                )
            else:
                # Include eth_type on non-IPv4 flows (e.g., ARP) so IPv4 packets still trigger 5-tuple learning
                match = parser.OFPMatch(
                    in_port=in_port,
                    eth_type=eth.ethertype,
                    eth_dst=dst,
                    eth_src=src,
                )
                if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                    self.add_flow(
                        datapath,
                        FLOW_L2_PRIORITY,
                        match,
                        actions,
                        buffer_id=msg.buffer_id,
                        idle_timeout=FLOW_IDLE_TIMEOUT,
                    )
                    return
                self.add_flow(
                    datapath,
                    FLOW_L2_PRIORITY,
                    match,
                    actions,
                    idle_timeout=FLOW_IDLE_TIMEOUT,
                )

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data,
        )
        datapath.send_msg(out)

    # ========================================================
    # Request Flow Statistics
    # ========================================================

    def _request_flow_stats(self, datapath):
        parser = datapath.ofproto_parser
        request = parser.OFPFlowStatsRequest(datapath=datapath)
        datapath.send_msg(request)

    # ========================================================
    # Flow Statistics & Mitigation Evaluation
    # ========================================================

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats_reply_handler(self, ev):
        flows = self.flow_collector.process_stats(ev.msg.body)

        for _, stats in flows.items():
            features, X = self.feature_extractor.extract(
                stats["total_packets"],
                stats["total_bytes"],
                stats["duration_us"],
            )

            result = self.ml_detector.detect(X)

            packets_per_sec = float(features["packets_per_sec"].iloc[0])
            bytes_per_sec = float(features["bytes_per_sec"].iloc[0])
            avg_packet_size = float(features["avg_packet_size"].iloc[0])

            self.logger.info(
                "RouteSense DEBUG | ML INPUT | %s | "
                "total_packets=%.2f | total_bytes=%.2f | duration_s=%.6f | "
                "packets_per_sec=%.6f | bytes_per_sec=%.6f | avg_packet_size=%.6f",
                stats["flow_key"],
                float(stats["total_packets"]),
                float(stats["total_bytes"]),
                float(features["duration_s"].iloc[0]),
                packets_per_sec,
                bytes_per_sec,
                avg_packet_size,
            )

            self.logger.info(
                "RouteSense DEBUG | X=%s",
                X[0].tolist(),
            )

            self.logger.info(
                "RouteSense FEATURES | %s | Packets=%d | Bytes=%d | "
                "Duration=%.0f us | PPS=%.2f | BPS=%.2f | AvgSize=%.2f",
                stats["flow_key"],
                stats["total_packets"],
                stats["total_bytes"],
                stats["duration_us"],
                packets_per_sec,
                bytes_per_sec,
                avg_packet_size,
            )

            self.logger.info(
                "RouteSense ML | %s | RF=%s | Confidence=%.4f | "
                "IF Score=%.6f | Threshold=%.6f | Detection=%s",
                stats["flow_key"],
                result["rf_prediction"],
                result["rf_confidence"],
                result["anomaly_score"],
                self.ml_detector.if_threshold,
                result["detection"],
            )

            try:
                insert_detection_event(
                    source_mac=stats["source_mac"],
                    destination_mac=stats["destination_mac"],
                    src_ip=stats["src_ip"],
                    dst_ip=stats["dst_ip"],
                    src_port=int(stats["src_port"]),
                    dst_port=int(stats["dst_port"]),
                    protocol=int(stats["protocol"]),
                    protocol_name=stats["protocol_name"],
                    flow_key=stats["flow_key"],
                    total_packets=int(stats["total_packets"]),
                    total_bytes=int(stats["total_bytes"]),
                    duration_us=float(stats["duration_us"]),
                    packets_per_sec=packets_per_sec,
                    bytes_per_sec=bytes_per_sec,
                    avg_packet_size=avg_packet_size,
                    rf_prediction=str(result["rf_prediction"]),
                    rf_confidence=float(result["rf_confidence"]),
                    anomaly_score=float(result["anomaly_score"]),
                    anomaly_threshold=float(self.ml_detector.if_threshold),
                    detection=str(result["detection"]),
                )
            except Exception as exc:
                self.logger.error("RouteSense DB: Failed to store detection event: %s", exc)

            # Evaluate automatic mitigation
            self._handle_mitigation(stats, result)

    def _handle_mitigation(self, flow_stats: dict, detection_result: dict):
        try:
            now = datetime.now(timezone.utc)
            decision = self.mitigation_engine.evaluate(flow_stats, detection_result, now=now)
        except Exception as exc:
            self.logger.error("RouteSense Mitigation: Evaluation failed: %s", exc)
            return

        if decision.action in ("NONE", "MONITOR", "ALREADY_MITIGATED", "SKIPPED_DISABLED"):
            if decision.action == "MONITOR" and decision.event_category in ("ATTACK", "ANOMALY"):
                self.logger.info("RouteSense Mitigation [MONITOR] | %s | %s", decision.flow_key, decision.reason)
            return

        expires_at = (
            now.replace(tzinfo=None) + timedelta(seconds=decision.block_duration_sec)
        ).isoformat(timespec="seconds")

        if decision.action == "PROPOSE_BLOCK":
            self.mitigation_engine.register_active_mitigation(decision, status="Proposed", now=now)
            insert_mitigation_action(
                flow_key=decision.flow_key,
                canonical_key=decision.canonical_key,
                src_ip=decision.src_ip,
                dst_ip=decision.dst_ip,
                src_port=decision.src_port,
                dst_port=decision.dst_port,
                protocol=decision.protocol,
                protocol_name=decision.protocol_name,
                source_mac=decision.source_mac,
                destination_mac=decision.destination_mac,
                attack_type=decision.attack_type,
                detection_type=decision.event_category,
                rf_confidence=decision.rf_confidence,
                anomaly_score=decision.anomaly_score,
                if_supported=decision.if_supported,
                consecutive_hits=decision.consecutive_hits,
                mode="dry_run",
                result="Proposed",
                action="PROPOSE_BLOCK",
                reason=decision.reason,
                block_duration_sec=decision.block_duration_sec,
                expires_at=expires_at,
                now=now,
            )
            upsert_blocked_flow(
                flow_key=decision.flow_key,
                canonical_key=decision.canonical_key,
                src_ip=decision.src_ip,
                dst_ip=decision.dst_ip,
                src_port=decision.src_port,
                dst_port=decision.dst_port,
                protocol=decision.protocol,
                protocol_name=decision.protocol_name,
                source_mac=decision.source_mac,
                destination_mac=decision.destination_mac,
                attack_type=decision.attack_type,
                rf_confidence=decision.rf_confidence,
                anomaly_score=decision.anomaly_score,
                mode="dry_run",
                status="Proposed",
                block_duration_sec=decision.block_duration_sec,
                now=now,
            )
            self.logger.warning("RouteSense Mitigation [DRY-RUN PROPOSED] | %s", decision.reason)
            return

        if decision.action == "BLOCK":
            prior_blocks = count_host_confirmed_blocks(decision.src_ip)
            escalate_to_isolation = prior_blocks >= max(1, REPEAT_OFFENDER_THRESHOLD - 1)

            if escalate_to_isolation:
                ok, dpid_str, cookie, err = self.openflow_mitigator.isolate_host_on_datapaths(
                    self.datapaths, decision.src_ip
                )
                if ok:
                    self.mitigation_engine.register_active_mitigation(decision, status="Blocked", now=now)
                    iso_reason = (
                        f"Repeat offender ({prior_blocks + 1} confirmed attacks): "
                        f"permanently isolated host {decision.src_ip}"
                    )
                    insert_mitigation_action(
                        flow_key=f"HOST:{decision.src_ip}",
                        canonical_key=f"HOST:{decision.src_ip}",
                        src_ip=decision.src_ip,
                        dst_ip="0.0.0.0",
                        src_port=0,
                        dst_port=0,
                        protocol=0,
                        protocol_name="ALL",
                        source_mac=decision.source_mac,
                        destination_mac="",
                        attack_type=decision.attack_type,
                        detection_type=decision.event_category,
                        rf_confidence=decision.rf_confidence,
                        anomaly_score=decision.anomaly_score,
                        if_supported=decision.if_supported,
                        consecutive_hits=decision.consecutive_hits,
                        mode="active",
                        result="Blocked",
                        action="HOST_ISOLATE",
                        reason=iso_reason,
                        block_duration_sec=0,
                        expires_at=None,
                        dpid=dpid_str,
                        now=now,
                    )
                    upsert_blocked_flow(
                        flow_key=f"HOST:{decision.src_ip}",
                        canonical_key=f"HOST:{decision.src_ip}",
                        src_ip=decision.src_ip,
                        dst_ip="0.0.0.0",
                        src_port=0,
                        dst_port=0,
                        protocol=0,
                        protocol_name="ALL",
                        source_mac=decision.source_mac,
                        destination_mac="",
                        attack_type=decision.attack_type,
                        rf_confidence=decision.rf_confidence,
                        anomaly_score=decision.anomaly_score,
                        mode="active",
                        status="Blocked",
                        block_duration_sec=0,
                        dpid=dpid_str,
                        cookie=cookie,
                        now=now,
                    )
                    self.logger.warning(
                        "RouteSense Mitigation [HOST ISOLATED PERMANENTLY] | %s | DPID=%s",
                        iso_reason,
                        dpid_str,
                    )
                    return

            ok, dpid_str, cookie, err = self.openflow_mitigator.block_flow_on_datapaths(
                self.datapaths, decision
            )
            if ok:
                self.mitigation_engine.register_active_mitigation(decision, status="Blocked", now=now)
                insert_mitigation_action(
                    flow_key=decision.flow_key,
                    canonical_key=decision.canonical_key,
                    src_ip=decision.src_ip,
                    dst_ip=decision.dst_ip,
                    src_port=decision.src_port,
                    dst_port=decision.dst_port,
                    protocol=decision.protocol,
                    protocol_name=decision.protocol_name,
                    source_mac=decision.source_mac,
                    destination_mac=decision.destination_mac,
                    attack_type=decision.attack_type,
                    detection_type=decision.event_category,
                    rf_confidence=decision.rf_confidence,
                    anomaly_score=decision.anomaly_score,
                    if_supported=decision.if_supported,
                    consecutive_hits=decision.consecutive_hits,
                    mode="active",
                    result="Blocked",
                    action="BLOCK",
                    reason=decision.reason,
                    block_duration_sec=decision.block_duration_sec,
                    expires_at=expires_at,
                    dpid=dpid_str,
                    now=now,
                )
                upsert_blocked_flow(
                    flow_key=decision.flow_key,
                    canonical_key=decision.canonical_key,
                    src_ip=decision.src_ip,
                    dst_ip=decision.dst_ip,
                    src_port=decision.src_port,
                    dst_port=decision.dst_port,
                    protocol=decision.protocol,
                    protocol_name=decision.protocol_name,
                    source_mac=decision.source_mac,
                    destination_mac=decision.destination_mac,
                    attack_type=decision.attack_type,
                    rf_confidence=decision.rf_confidence,
                    anomaly_score=decision.anomaly_score,
                    mode="active",
                    status="Blocked",
                    block_duration_sec=decision.block_duration_sec,
                    dpid=dpid_str,
                    cookie=cookie,
                    now=now,
                )
                self.logger.warning("RouteSense Mitigation [BLOCKED] | %s | DPID=%s", decision.reason, dpid_str)
            else:
                fail_reason = f"{decision.reason} | OpenFlow failure: {err}"
                insert_mitigation_action(
                    flow_key=decision.flow_key,
                    canonical_key=decision.canonical_key,
                    src_ip=decision.src_ip,
                    dst_ip=decision.dst_ip,
                    src_port=decision.src_port,
                    dst_port=decision.dst_port,
                    protocol=decision.protocol,
                    protocol_name=decision.protocol_name,
                    source_mac=decision.source_mac,
                    destination_mac=decision.destination_mac,
                    attack_type=decision.attack_type,
                    detection_type=decision.event_category,
                    rf_confidence=decision.rf_confidence,
                    anomaly_score=decision.anomaly_score,
                    if_supported=decision.if_supported,
                    consecutive_hits=decision.consecutive_hits,
                    mode="active",
                    result="Failed",
                    action="FAIL",
                    reason=fail_reason,
                    block_duration_sec=decision.block_duration_sec,
                    expires_at=expires_at,
                    now=now,
                )
                self.logger.error("RouteSense Mitigation [FAILED] | %s", fail_reason)

    # ========================================================
    # Sync Runtime Config, Expiration & Manual Unblocks
    # ========================================================

    def _process_control_plane_tasks(self):
        try:
            db_cfg = get_mitigation_config()
            self.mitigation_engine.update_config(
                mitigation_enabled=db_cfg["mitigation_enabled"],
                dry_run=db_cfg["dry_run"],
                rf_confidence_threshold=db_cfg["rf_confidence_threshold"],
                consecutive_windows=db_cfg["consecutive_windows"],
                require_anomaly_support=db_cfg["require_anomaly_support"],
                block_duration_sec=db_cfg["block_duration_sec"],
            )
        except Exception as exc:
            self.logger.error("RouteSense Mitigation: Failed to sync config: %s", exc)

        try:
            now = datetime.now(timezone.utc)
            self.mitigation_engine.expire_stale(now=now)
            expired_rows = expire_blocked_flows(now=now)
            for row in expired_rows:
                self.mitigation_engine.mark_unblocked(row["flow_key"])
                self.logger.info("RouteSense Mitigation: Flow %s expired automatically.", row["flow_key"])
        except Exception as exc:
            self.logger.error("RouteSense Mitigation: Failed to expire flows: %s", exc)

        try:
            pending_unblocks = get_pending_unblock_flows()
            for row in pending_unblocks:
                ok, err = self.openflow_mitigator.unblock_flow_on_datapaths(self.datapaths, row)
                if ok:
                    mark_flow_unblocked(
                        flow_id=row["id"],
                        reason="Manually unblocked via dashboard and OpenFlow rule removed.",
                    )
                    self.mitigation_engine.mark_unblocked(row["flow_key"])
                    self.logger.info("RouteSense Mitigation [UNBLOCKED] | %s", row["flow_key"])
                else:
                    self.logger.error(
                        "RouteSense Mitigation: Failed to remove OpenFlow rule for %s: %s",
                        row["flow_key"],
                        err,
                    )
        except Exception as exc:
            self.logger.error("RouteSense Mitigation: Failed to process pending unblocks: %s", exc)

    # ========================================================
    # Monitoring Loop
    # ========================================================

    def _monitor(self):
        while True:
            self._process_control_plane_tasks()

            for datapath in list(self.datapaths.values()):
                try:
                    self._request_flow_stats(datapath)
                except Exception as exc:
                    self.logger.error("RouteSense: Failed to request flow stats: %s", exc)

            hub.sleep(FLOW_STATS_INTERVAL)

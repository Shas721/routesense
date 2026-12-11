# ============================================================
# RouteSense OpenFlow Mitigation Rule Manager
# ============================================================

import logging
import zlib

try:
    from .config import MITIGATION_COOKIE_BASE, MITIGATION_DROP_PRIORITY
except ImportError:
    from config import MITIGATION_COOKIE_BASE, MITIGATION_DROP_PRIORITY


logger = logging.getLogger("routesense.openflow_mitigator")


def build_five_tuple_match_kwargs(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    protocol: int,
) -> dict:
    """Build OpenFlow 1.3 match fields targeting only the specified 5-tuple IPv4 flow."""
    proto = int(protocol)
    kwargs = {
        "eth_type": 0x0800,
        "ipv4_src": str(src_ip),
    }
    if dst_ip and str(dst_ip) != "0.0.0.0":
        kwargs["ipv4_dst"] = str(dst_ip)
    if proto > 0:
        kwargs["ip_proto"] = proto

    if proto == 6:
        if int(src_port) > 0:
            kwargs["tcp_src"] = int(src_port)
        if int(dst_port) > 0:
            kwargs["tcp_dst"] = int(dst_port)
    elif proto == 17:
        if int(src_port) > 0:
            kwargs["udp_src"] = int(src_port)
        if int(dst_port) > 0:
            kwargs["udp_dst"] = int(dst_port)

    return kwargs


def compute_rule_cookie(flow_key: str) -> int:
    """Compute a deterministic 64-bit OpenFlow cookie for a mitigated flow key."""
    digest = zlib.crc32(flow_key.encode("utf-8")) & 0xFFFFFFFF
    return int(MITIGATION_COOKIE_BASE | digest)


class OpenFlowMitigator:
    """Installs and removes high-priority 5-tuple OpenFlow DROP rules safely."""

    def install_drop_rule(
        self,
        datapath,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        protocol: int,
        duration_sec: int,
        cookie: int = 0,
    ) -> tuple[bool, str | None]:
        """Install an OpenFlow 1.3 DROP rule for a single 5-tuple flow."""
        try:
            ofproto = datapath.ofproto
            parser = datapath.ofproto_parser

            match_kwargs = build_five_tuple_match_kwargs(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
            )
            match = parser.OFPMatch(**match_kwargs)

            # Empty instructions list in OpenFlow 1.3 drops matching packets.
            mod = parser.OFPFlowMod(
                datapath=datapath,
                cookie=int(cookie),
                command=ofproto.OFPFC_ADD,
                priority=MITIGATION_DROP_PRIORITY,
                hard_timeout=int(duration_sec),
                idle_timeout=0,
                match=match,
                instructions=[],
            )
            datapath.send_msg(mod)
            logger.info(
                "Installed OpenFlow DROP rule on DPID=%s | %s:%s -> %s:%s (proto=%s, duration=%ss)",
                getattr(datapath, "id", "?"),
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                protocol,
                duration_sec,
            )
            return True, None
        except Exception as exc:
            logger.error(
                "Failed to install OpenFlow DROP rule on DPID=%s: %s",
                getattr(datapath, "id", "?"),
                exc,
            )
            return False, str(exc)

    def remove_drop_rule(
        self,
        datapath,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        protocol: int,
        cookie: int = 0,
    ) -> tuple[bool, str | None]:
        """Remove the high-priority 5-tuple DROP rule without touching forwarding flows."""
        try:
            ofproto = datapath.ofproto
            parser = datapath.ofproto_parser

            match_kwargs = build_five_tuple_match_kwargs(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
            )
            match = parser.OFPMatch(**match_kwargs)

            mod = parser.OFPFlowMod(
                datapath=datapath,
                cookie=int(cookie),
                cookie_mask=0xFFFFFFFFFFFFFFFF if cookie else 0,
                command=ofproto.OFPFC_DELETE_STRICT,
                out_port=ofproto.OFPP_ANY,
                out_group=ofproto.OFPG_ANY,
                priority=MITIGATION_DROP_PRIORITY,
                match=match,
            )
            datapath.send_msg(mod)
            logger.info(
                "Removed OpenFlow DROP rule on DPID=%s | %s:%s -> %s:%s (proto=%s)",
                getattr(datapath, "id", "?"),
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                protocol,
            )
            return True, None
        except Exception as exc:
            logger.error(
                "Failed to remove OpenFlow DROP rule on DPID=%s: %s",
                getattr(datapath, "id", "?"),
                exc,
            )
            return False, str(exc)

    def block_flow_on_datapaths(
        self,
        datapaths: dict,
        decision,
    ) -> tuple[bool, str, int, str | None]:
        """Install a drop rule across connected switches. Returns (ok, dpids_csv, cookie, err)."""
        if not datapaths:
            return False, "", 0, "No OpenFlow switches connected"

        cookie = compute_rule_cookie(decision.flow_key)
        succeeded_dpids = []
        errors = []

        for dpid, datapath in list(datapaths.items()):
            ok, err = self.install_drop_rule(
                datapath=datapath,
                src_ip=decision.src_ip,
                dst_ip=decision.dst_ip,
                src_port=decision.src_port,
                dst_port=decision.dst_port,
                protocol=decision.protocol,
                duration_sec=decision.block_duration_sec,
                cookie=cookie,
            )
            if ok:
                succeeded_dpids.append(str(dpid))
            else:
                errors.append(f"DPID {dpid}: {err}")

        if succeeded_dpids:
            return True, ",".join(succeeded_dpids), cookie, ("; ".join(errors) if errors else None)

        return False, "", cookie, "; ".join(errors) if errors else "Unknown OpenFlow failure"

    def isolate_host_on_datapaths(
        self,
        datapaths: dict,
        src_ip: str,
    ) -> tuple[bool, str, int, str | None]:
        """Install a permanent (hard_timeout=0) host-wide DROP rule for all IPv4 traffic from src_ip."""
        if not datapaths:
            return False, "", 0, "No OpenFlow switches connected"

        host_key = f"HOST:{src_ip}"
        cookie = compute_rule_cookie(host_key)
        succeeded_dpids = []
        errors = []

        for dpid, datapath in list(datapaths.items()):
            ok, err = self.install_drop_rule(
                datapath=datapath,
                src_ip=src_ip,
                dst_ip="0.0.0.0",
                src_port=0,
                dst_port=0,
                protocol=0,
                duration_sec=0,
                cookie=cookie,
            )
            if ok:
                succeeded_dpids.append(str(dpid))
            else:
                errors.append(f"DPID {dpid}: {err}")

        if succeeded_dpids:
            return True, ",".join(succeeded_dpids), cookie, ("; ".join(errors) if errors else None)

        return False, "", cookie, "; ".join(errors) if errors else "Unknown OpenFlow host-isolation failure"

    def unblock_flow_on_datapaths(
        self,
        datapaths: dict,
        flow_record: dict,
    ) -> tuple[bool, str | None]:
        """Remove a drop rule from connected switches."""
        if not datapaths:
            return False, "No OpenFlow switches connected"

        cookie = int(flow_record.get("cookie") or 0)
        any_ok = False
        errors = []

        for dpid, datapath in list(datapaths.items()):
            ok, err = self.remove_drop_rule(
                datapath=datapath,
                src_ip=flow_record["src_ip"],
                dst_ip=flow_record["dst_ip"],
                src_port=int(flow_record["src_port"]),
                dst_port=int(flow_record["dst_port"]),
                protocol=int(flow_record["protocol"]),
                cookie=cookie,
            )
            if ok:
                any_ok = True
            else:
                errors.append(f"DPID {dpid}: {err}")

        if any_ok:
            return True, None
        return False, "; ".join(errors) if errors else "Unknown OpenFlow unblock failure"

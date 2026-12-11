import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Monitor,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldOff,
  Trash2,
  Unlock,
  WifiOff,
  X,
} from 'lucide-react';
import { fetchTopology, recoverTopology, resetTopology, unblockFlow } from '../api/client';
import type {
  EventResponse,
  TopologyHost,
  TopologyLink,
  TopologyResponse,
} from '../api/client';

interface Props {
  isBackendUp: boolean | null;
}

const formatBytes = (bytes: number) => {
  if (bytes >= 1048576) return `${(bytes / 1048576).toFixed(2)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${Math.round(bytes)} B`;
};

const formatBps = (bps: number) => {
  if (bps >= 1048576) return `${(bps / 1048576).toFixed(1)} MB/s`;
  if (bps >= 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
  return `${Math.round(bps)} B/s`;
};

const formatTime = (ts?: string | null) => {
  if (!ts) return '—';
  const utc = ts.endsWith('Z') ? ts : `${ts}Z`;
  const d = new Date(utc);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleTimeString([], { hour12: false });
};

const NetworkTopology: React.FC<Props> = ({ isBackendUp }) => {
  const [topology, setTopology] = useState<TopologyResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selectedHostIp, setSelectedHostIp] = useState<string | null>(null);
  const [unblockingId, setUnblockingId] = useState<number | null>(null);
  const [isRecovering, setIsRecovering] = useState(false);
  const [isResetting, setIsResetting] = useState(false);

  useEffect(() => {
    let cancelled = false;
    const poll = async () => {
      try {
        const data = await fetchTopology();
        if (!cancelled) {
          setTopology(data);
          setError(null);
        }
      } catch (err: any) {
        if (!cancelled) {
          setError(err?.message || 'Unable to reach topology telemetry endpoint');
        }
      }
    };
    void poll();
    const interval = setInterval(() => {
      void poll();
    }, 2000);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, []);

  const handleQuickUnblock = async (flowId: number) => {
    setUnblockingId(flowId);
    try {
      await unblockFlow(flowId);
      const data = await fetchTopology();
      setTopology(data);
    } catch (err: any) {
      setError(err?.message || 'Failed to unblock flow');
    } finally {
      setUnblockingId(null);
    }
  };

  const handleRecoverNormal = async () => {
    setIsRecovering(true);
    try {
      await recoverTopology();
      const data = await fetchTopology();
      setTopology(data);
      setError(null);
    } catch (err: any) {
      setError(err?.message || 'Failed to recover topology');
    } finally {
      setIsRecovering(false);
    }
  };

  const handleResetAll = async () => {
    if (!window.confirm('Reset all events, mitigation logs, blocks, and discovered hosts to start from scratch?')) {
      return;
    }
    setIsResetting(true);
    try {
      await resetTopology();
      setSelectedHostIp(null);
      const data = await fetchTopology();
      setTopology(data);
      setError(null);
    } catch (err: any) {
      setError(err?.message || 'Failed to reset topology state');
    } finally {
      setIsResetting(false);
    }
  };

  if (isBackendUp === false && !topology) {
    return (
      <div className="bg-surface border border-status-threat-border rounded p-8 flex flex-col items-center justify-center text-center shadow-panel my-6">
        <div className="p-2.5 rounded-full bg-status-threat-subtle text-status-threat border border-status-threat-border mb-3">
          <WifiOff size={28} />
        </div>
        <h2 className="text-xs font-semibold text-text-primary uppercase tracking-wider">
          Backend Telemetry Unavailable
        </h2>
        <p className="text-xs text-text-muted max-w-md mt-1 leading-relaxed">
          Cannot connect to the FastAPI backend to retrieve live SDN switch, host, and mitigation state.
        </p>
      </div>
    );
  }

  const stats = topology?.stats;
  const hosts = topology?.hosts ?? [];
  const links = topology?.links ?? [];
  const switches = topology?.switches ?? [
    { id: 's1', label: 'Open vSwitch (s1)', dpid: '1', status: 'standby', updated_at: null },
  ];
  const primarySwitch = switches[0];
  const recentEvents = topology?.recent_events ?? [];
  const activeBlocks = topology?.active_blocks ?? [];
  const recentMitigations = topology?.recent_mitigations ?? [];
  const recoveryEvents = topology?.recovery_events ?? [];

  // Latest active attack or confirmed block for the Attack Alert Panel
  const latestAlertEvent: EventResponse | undefined = recentEvents.find(
    e => e.overall_status === 'ATTACK_DETECTED' || e.overall_status === 'ANOMALY_DETECTED'
  );
  const latestConfirmedBlock = activeBlocks.find(b => b.status === 'Blocked');
  const latestProposal = activeBlocks.find(b => b.status === 'Proposed');

  const selectedHost: TopologyHost | undefined = hosts.find(h => h.ip === selectedHostIp);

  // Compute SVG layout coordinates (viewBox 900 x 470)
  const ctrlPos = { x: 450, y: 58 };
  const swPos = { x: 450, y: 195 };
  const hostY = 365;
  const hostPositions = hosts.map((_, idx) => {
    if (hosts.length === 1) return { x: 450, y: hostY };
    const margin = 170;
    const span = 900 - margin * 2;
    const step = span / Math.max(hosts.length - 1, 1);
    return { x: margin + idx * step, y: hostY };
  });

  const modeBadge = !stats
    ? { text: 'CONNECTING', cls: 'text-text-muted bg-surface-subtle border-surface-border' }
    : !stats.mitigation_enabled
      ? { text: 'MITIGATION OFF', cls: 'text-text-muted bg-surface-subtle border-surface-border' }
      : stats.dry_run
        ? { text: 'DRY-RUN MODE', cls: 'text-status-anomaly bg-status-anomaly-subtle border-status-anomaly-border' }
        : { text: 'ACTIVE BLOCKING', cls: 'text-status-threat bg-status-threat-subtle border-status-threat-border' };

  return (
    <div className="space-y-4">
      {/* Error Banner */}
      {error && (
        <div className="bg-status-threat-subtle border border-status-threat-border rounded px-4 py-2.5 flex items-center justify-between text-xs text-status-threat">
          <div className="flex items-center gap-2 font-mono">
            <AlertTriangle size={14} />
            <span>{error}</span>
          </div>
          <button
            onClick={() => setError(null)}
            className="text-[11px] font-mono underline cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* 1. Live SDN Statistics Bar */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
        <KpiCard
          label="Total Devices"
          value={stats?.total_devices ?? 2}
          subtext={`1 ctrl · ${switches.length} sw · ${hosts.length} hosts`}
          accent="bg-accent"
        />
        <KpiCard
          label="Connected"
          value={stats?.connected_devices ?? 0}
          subtext={topology?.ryu_connected ? 'Ryu + OVS online' : 'Awaiting switch/hosts'}
          valueColor="text-status-normal"
          accent="bg-status-normal"
        />
        <KpiCard
          label="Isolated / Flow-Blocked"
          value={(stats?.isolated_devices ?? 0) + (stats?.flow_blocked_devices ?? 0)}
          subtext={`${stats?.isolated_devices ?? 0} isolated · ${stats?.flow_blocked_devices ?? 0} flow-blocked`}
          valueColor={
            (stats?.isolated_devices ?? 0) + (stats?.flow_blocked_devices ?? 0) > 0
              ? 'text-status-threat'
              : 'text-text-primary'
          }
          accent="bg-status-threat"
        />
        <KpiCard
          label="Active Attacks"
          value={stats?.active_attacks ?? 0}
          subtext={`${stats?.total_attacks_detected ?? 0} total detected`}
          valueColor={(stats?.active_attacks ?? 0) > 0 ? 'text-status-threat' : 'text-text-primary'}
          accent="bg-status-anomaly"
        />
        <KpiCard
          label="Monitored Flows"
          value={stats?.total_monitored_flows ?? 0}
          subtext="Live 5-tuple streams"
          accent="bg-accent-secondary"
        />
        <div className="bg-surface border border-surface-border rounded p-3 shadow-panel flex flex-col justify-between relative overflow-hidden">
          <div className="absolute top-0 left-0 right-0 h-[2px] bg-accent" />
          <span className="text-[10px] font-medium uppercase tracking-wider text-text-muted">
            Traffic Volume
          </span>
          <div className="text-lg font-bold font-mono text-text-primary tabular-nums mt-1">
            {formatBytes(stats?.current_traffic_volume_bytes ?? 0)}
          </div>
          <div className="text-[10px] font-mono text-text-muted mt-1 truncate">
            Live OpenFlow window
          </div>
        </div>
      </div>

      {/* 2. Attack / Isolation Alert Panel (Live Backend Data Only) */}
      {(latestConfirmedBlock || latestProposal || latestAlertEvent) && (
        <div
          className={`rounded border p-3.5 shadow-panel flex flex-wrap items-center justify-between gap-3 ${
            latestConfirmedBlock || latestAlertEvent?.overall_status === 'ATTACK_DETECTED'
              ? 'bg-status-threat-subtle/70 border-status-threat-border'
              : 'bg-status-anomaly-subtle/70 border-status-anomaly-border'
          }`}
        >
          <div className="flex items-start gap-3">
            <div
              className={`p-2 rounded border shrink-0 ${
                latestConfirmedBlock || latestAlertEvent?.overall_status === 'ATTACK_DETECTED'
                  ? 'bg-status-threat-subtle text-status-threat border-status-threat-border'
                  : 'bg-status-anomaly-subtle text-status-anomaly border-status-anomaly-border'
              }`}
            >
              <ShieldAlert size={18} />
            </div>
            <div className="space-y-1 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-semibold text-text-primary uppercase tracking-wider text-[11px]">
                  {latestConfirmedBlock
                    ? `${latestConfirmedBlock.block_state}: ${latestConfirmedBlock.attack_type}`
                    : latestProposal
                      ? `DRY-RUN PROPOSED: ${latestProposal.attack_type}`
                      : `Live Threat Alert: ${latestAlertEvent?.rf_prediction_class}`}
                </span>
                <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-surface border border-surface-border text-text-secondary">
                  {latestConfirmedBlock
                    ? latestConfirmedBlock.block_state
                    : latestProposal
                      ? 'PROPOSED (NO DROP RULE)'
                      : 'MONITORING'}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] text-text-secondary">
                <span>
                  Src:{' '}
                  <strong className="text-text-primary">
                    {latestConfirmedBlock?.src_ip || latestProposal?.src_ip || latestAlertEvent?.src_ip || '—'}
                  </strong>
                </span>
                <span>
                  Dst:{' '}
                  <strong className="text-text-primary">
                    {latestConfirmedBlock?.dst_ip || latestProposal?.dst_ip || latestAlertEvent?.dst_ip || '—'}
                  </strong>
                </span>
                <span>
                  RF:{' '}
                  <strong className="text-text-primary">
                    {latestConfirmedBlock?.attack_type ||
                      latestProposal?.attack_type ||
                      latestAlertEvent?.rf_prediction_class}
                  </strong>
                  {(() => {
                    const conf =
                      latestConfirmedBlock?.rf_confidence ??
                      latestProposal?.rf_confidence ??
                      latestAlertEvent?.rf_confidence;
                    return conf != null ? ` (${(conf * 100).toFixed(1)}%)` : '';
                  })()}
                </span>
                {latestAlertEvent && (
                  <span>
                    IF Score:{' '}
                    <strong className={latestAlertEvent.is_anomaly ? 'text-status-anomaly' : 'text-text-primary'}>
                      {latestAlertEvent.anomaly_score.toFixed(4)}
                    </strong>{' '}
                    ({latestAlertEvent.is_anomaly ? 'ANOMALY' : 'NORMAL'})
                  </span>
                )}
                <span className="text-text-muted">
                  Time:{' '}
                  {formatTime(
                    latestConfirmedBlock?.created_at ||
                      latestProposal?.created_at ||
                      latestAlertEvent?.timestamp
                  )}
                </span>
              </div>
            </div>
          </div>

          {latestConfirmedBlock && (
            <button
              onClick={() => handleQuickUnblock(latestConfirmedBlock.id)}
              disabled={unblockingId === latestConfirmedBlock.id}
              className="h-7 px-3 rounded bg-surface border border-surface-border text-[11px] font-mono text-text-primary hover:border-accent hover:text-accent flex items-center gap-1.5 cursor-pointer"
            >
              <Unlock size={12} />
              <span>{unblockingId === latestConfirmedBlock.id ? 'Unblocking...' : 'Manual Unblock'}</span>
            </button>
          )}
        </div>
      )}

      {/* 3. Main Animated Topology Canvas + Optional Host Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div
          className={`${
            selectedHost ? 'lg:col-span-8' : 'lg:col-span-12'
          } bg-[#0F141A] border border-surface-border rounded shadow-panel overflow-hidden flex flex-col`}
        >
          {/* Canvas Toolbar */}
          <div className="px-4 py-2.5 bg-surface border-b border-surface-border flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <span
                className={`inline-flex items-center gap-1.5 font-mono text-[10px] px-2 py-0.5 rounded border font-medium uppercase ${
                  topology?.ryu_connected
                    ? 'bg-status-normal-subtle text-status-normal border-status-normal-border'
                    : 'bg-status-anomaly-subtle text-status-anomaly border-status-anomaly-border'
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    topology?.ryu_connected ? 'bg-status-normal animate-pulse' : 'bg-status-anomaly'
                  }`}
                />
                {topology?.ryu_connected ? 'LIVE SDN TOPOLOGY' : 'STANDBY · AWAITING SWITCH'}
              </span>
              <span className={`font-mono text-[10px] px-2 py-0.5 rounded border ${modeBadge.cls}`}>
                {modeBadge.text}
              </span>
            </div>

            {/* Legend & Quick Controls */}
            <div className="flex flex-wrap items-center gap-3 text-[10px] font-mono text-text-muted">
              <span className="flex items-center gap-1">
                <span className="w-2 h-2 rounded-full bg-[#38BDF8]" /> Normal
              </span>
              <span className="flex items-center gap-1">
                <span className="w-2 h-2 rounded-full bg-status-anomaly" /> Suspicious / Recovery
              </span>
              <span className="flex items-center gap-1">
                <span className="w-2 h-2 rounded-full bg-[#EF4444]" /> Attack / Blocked
              </span>

              <div className="flex items-center gap-1.5 pl-2 border-l border-surface-border">
                <button
                  onClick={handleRecoverNormal}
                  disabled={isRecovering || isResetting}
                  title="Unblock active flows and return discovered hosts to green CONNECTED state"
                  className="h-6 px-2.5 rounded bg-status-normal-subtle border border-status-normal-border text-status-normal hover:bg-status-normal/20 flex items-center gap-1 cursor-pointer disabled:opacity-50"
                >
                  <RotateCcw size={11} />
                  <span>{isRecovering ? 'Recovering...' : 'Recover Normal'}</span>
                </button>
                <button
                  onClick={handleResetAll}
                  disabled={isRecovering || isResetting}
                  title="Clear all events, blocks, history, and hosts to start fresh from scratch"
                  className="h-6 px-2.5 rounded bg-status-threat-subtle border border-status-threat-border text-status-threat hover:bg-status-threat/20 flex items-center gap-1 cursor-pointer disabled:opacity-50"
                >
                  <Trash2 size={11} />
                  <span>{isResetting ? 'Resetting...' : 'Reset All'}</span>
                </button>
              </div>
            </div>
          </div>

          {/* Interactive SVG Network Diagram */}
          <div className="relative w-full min-h-[430px] flex items-center justify-center p-2">
            <svg
              viewBox="0 0 900 470"
              className="w-full h-auto max-h-[470px] select-none"
              role="img"
              aria-label="Live SDN Network Topology"
            >
              <defs>
                {/* Background grid */}
                <pattern id="socGrid" width="28" height="28" patternUnits="userSpaceOnUse">
                  <path
                    d="M 28 0 L 0 0 0 28"
                    fill="none"
                    stroke="#1E2631"
                    strokeWidth="0.7"
                  />
                </pattern>
                <filter id="glowBlue" x="-30%" y="-30%" width="160%" height="160%">
                  <feGaussianBlur stdDeviation="3" result="blur" />
                  <feMerge>
                    <feMergeNode in="blur" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>
                <filter id="glowRed" x="-30%" y="-30%" width="160%" height="160%">
                  <feGaussianBlur stdDeviation="3.5" result="blur" />
                  <feMerge>
                    <feMergeNode in="blur" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>
              </defs>

              <rect width="900" height="470" fill="url(#socGrid)" />

              {/* Control Plane Link: Ryu Controller -> Switch s1 */}
              <g>
                <line
                  x1={ctrlPos.x}
                  y1={ctrlPos.y + 34}
                  x2={swPos.x}
                  y2={swPos.y - 34}
                  stroke={topology?.ryu_connected ? '#38BDF8' : '#4A5462'}
                  strokeWidth="1.8"
                  strokeDasharray="6 5"
                  opacity={topology?.ryu_connected ? 0.85 : 0.45}
                />
                {topology?.ryu_connected && (
                  <circle r="3" fill="#38BDF8" filter="url(#glowBlue)">
                    <animateMotion
                      dur="2.4s"
                      repeatCount="indefinite"
                      path={`M ${ctrlPos.x} ${ctrlPos.y + 34} L ${swPos.x} ${swPos.y - 34}`}
                    />
                  </circle>
                )}
                <rect
                  x={ctrlPos.x - 76}
                  y={(ctrlPos.y + swPos.y) / 2 - 10}
                  width="152"
                  height="20"
                  rx="4"
                  fill="#171B20"
                  stroke="#2D3540"
                />
                <text
                  x={ctrlPos.x}
                  y={(ctrlPos.y + swPos.y) / 2 + 3}
                  textAnchor="middle"
                  fill="#8FA0B3"
                  fontSize="9.5"
                  fontFamily="monospace"
                >
                  OpenFlow 1.3 · Stats Poll
                </text>
              </g>

              {/* Data Plane Links: Switch s1 <-> Hosts */}
              {hosts.map((host, idx) => {
                const pos = hostPositions[idx];
                const link: TopologyLink | undefined = links.find(l => l.host_ip === host.ip);
                const status = link?.status ?? 'normal';
                const pps = link?.packets_per_sec ?? 0;
                const bps = link?.bytes_per_sec ?? 0;
                const direction = link?.direction ?? 'idle';

                const isIsolated = status === 'host_isolated';
                const isFlowBlocked = status === 'flow_blocked';
                const isVerifying = status === 'verifying_recovery';
                const isAttack = status === 'attack';
                const isSuspicious = status === 'suspicious';

                const strokeColor =
                  isIsolated || isAttack
                    ? '#EF4444'
                    : isFlowBlocked || isSuspicious || isVerifying
                      ? '#F59E0B'
                      : '#38BDF8';

                const startX = swPos.x;
                const startY = swPos.y + 34;
                const endX = pos.x;
                const endY = pos.y - 38;
                const midX = (startX + endX) / 2;
                const midY = (startY + endY) / 2;

                // Determine packet dot count and animation speed from actual PPS
                const shouldAnimate =
                  !isIsolated && !isVerifying && !isFlowBlocked && (pps > 0 || topology?.ryu_connected);
                const speedSec = pps > 500 ? 0.65 : pps > 50 ? 1.1 : pps > 0 ? 1.8 : 3.2;
                const dotCount = isAttack ? 4 : pps > 20 ? 3 : pps > 0 ? 2 : 1;

                return (
                  <g key={host.ip}>
                    {isIsolated ? (
                      <>
                        {/* Broken / Disconnected Red Link */}
                        <line
                          x1={startX}
                          y1={startY}
                          x2={midX - 18}
                          y2={midY - 8}
                          stroke="#EF4444"
                          strokeWidth="2.2"
                          strokeDasharray="5 5"
                          opacity="0.85"
                        />
                        <line
                          x1={midX + 18}
                          y1={midY + 8}
                          x2={endX}
                          y2={endY}
                          stroke="#EF4444"
                          strokeWidth="2.2"
                          strokeDasharray="5 5"
                          opacity="0.45"
                        />
                        {/* Red X break symbol */}
                        <circle
                          cx={midX}
                          cy={midY}
                          r="13"
                          fill="#2B1418"
                          stroke="#EF4444"
                          strokeWidth="1.8"
                          filter="url(#glowRed)"
                        />
                        <path
                          d={`M ${midX - 5} ${midY - 5} L ${midX + 5} ${midY + 5} M ${midX + 5} ${midY - 5} L ${midX - 5} ${midY + 5}`}
                          stroke="#FCA5A5"
                          strokeWidth="2"
                          strokeLinecap="round"
                        />
                      </>
                    ) : (
                      <>
                        <line
                          x1={startX}
                          y1={startY}
                          x2={endX}
                          y2={endY}
                          stroke={strokeColor}
                          strokeWidth={isAttack ? '3' : '2'}
                          strokeDasharray={isFlowBlocked || isVerifying ? '6 5' : undefined}
                          opacity={isVerifying ? 0.55 : 0.85}
                          filter={isAttack ? 'url(#glowRed)' : 'url(#glowBlue)'}
                        />

                        {/* Animated Packet Dots */}
                        {shouldAnimate &&
                          Array.from({ length: dotCount }).map((_, dotIdx) => {
                            const beginDelay = `${((dotIdx * speedSec) / dotCount).toFixed(2)}s`;
                            const forwardPath = `M ${endX} ${endY} L ${startX} ${startY}`;
                            const reversePath = `M ${startX} ${startY} L ${endX} ${endY}`;
                            const path =
                              direction === 'inbound'
                                ? reversePath
                                : direction === 'bidirectional' && dotIdx % 2 === 1
                                  ? reversePath
                                  : forwardPath;
                            return (
                              <circle
                                key={dotIdx}
                                r={isAttack ? 4.2 : 3.2}
                                fill={isAttack ? '#FCA5A5' : isSuspicious ? '#FCD34D' : '#7DD3FC'}
                                filter={isAttack ? 'url(#glowRed)' : 'url(#glowBlue)'}
                              >
                                <animateMotion
                                  dur={`${speedSec}s`}
                                  begin={beginDelay}
                                  repeatCount="indefinite"
                                  path={path}
                                />
                              </circle>
                            );
                          })}
                      </>
                    )}

                    {/* Link Rate / State Badge */}
                    <g transform={`translate(${midX}, ${midY + (isIsolated ? 24 : 0)})`}>
                      <rect
                        x="-58"
                        y="-10"
                        width="116"
                        height="20"
                        rx="4"
                        fill="#141920"
                        stroke={strokeColor}
                        strokeWidth="0.9"
                        opacity="0.95"
                      />
                      <text
                        x="0"
                        y="3.5"
                        textAnchor="middle"
                        fill={
                          isIsolated || isAttack
                            ? '#FCA5A5'
                            : isFlowBlocked || isVerifying
                              ? '#FDE68A'
                              : '#BAE6FD'
                        }
                        fontSize="9.5"
                        fontFamily="monospace"
                      >
                        {isIsolated
                          ? 'ISOLATED · LINK CUT'
                          : isFlowBlocked
                            ? 'FLOW BLOCKED'
                            : isVerifying
                              ? 'VERIFYING RECOVERY'
                              : `${pps.toFixed(1)} pps · ${formatBps(bps)}`}
                      </text>
                    </g>
                  </g>
                );
              })}

              {/* Ryu SDN Controller Node */}
              <g transform={`translate(${ctrlPos.x}, ${ctrlPos.y})`}>
                <rect
                  x="-115"
                  y="-34"
                  width="230"
                  height="68"
                  rx="8"
                  fill="#19212B"
                  stroke={topology?.ryu_connected ? '#38BDF8' : '#4A5462'}
                  strokeWidth="1.5"
                  filter={topology?.ryu_connected ? 'url(#glowBlue)' : undefined}
                />
                <text
                  x="0"
                  y="-10"
                  textAnchor="middle"
                  fill="#F1F5F9"
                  fontSize="12"
                  fontWeight="700"
                >
                  Ryu SDN Controller
                </text>
                <text
                  x="0"
                  y="7"
                  textAnchor="middle"
                  fill="#94A3B8"
                  fontSize="10"
                  fontFamily="monospace"
                >
                  127.0.0.1:6653 · ML + Mitigation
                </text>
                <text
                  x="0"
                  y="23"
                  textAnchor="middle"
                  fill={topology?.ryu_connected ? '#4ADE80' : '#FBBF24'}
                  fontSize="9.5"
                  fontFamily="monospace"
                >
                  {topology?.ryu_connected ? '● CONTROL PLANE ACTIVE' : '● STANDBY'}
                </text>
              </g>

              {/* Open vSwitch Node */}
              <g transform={`translate(${swPos.x}, ${swPos.y})`}>
                <rect
                  x="-130"
                  y="-34"
                  width="260"
                  height="68"
                  rx="8"
                  fill="#1E2733"
                  stroke={primarySwitch.status === 'connected' ? '#78AFA9' : '#4A5462'}
                  strokeWidth="1.8"
                />
                <text
                  x="0"
                  y="-10"
                  textAnchor="middle"
                  fill="#F8FAFC"
                  fontSize="12.5"
                  fontWeight="700"
                >
                  {primarySwitch.label}
                </text>
                <text
                  x="0"
                  y="7"
                  textAnchor="middle"
                  fill="#94A3B8"
                  fontSize="10"
                  fontFamily="monospace"
                >
                  DPID: {primarySwitch.dpid} · OpenFlow 1.3
                </text>
                <text
                  x="0"
                  y="23"
                  textAnchor="middle"
                  fill="#78AFA9"
                  fontSize="9.5"
                  fontFamily="monospace"
                >
                  {hosts.length} hosts · {stats?.active_blocked_count ?? 0} drop rules active
                </text>
              </g>

              {/* Host Nodes */}
              {hosts.map((host, idx) => {
                const pos = hostPositions[idx];
                const isSelected = selectedHostIp === host.ip;
                const isIsolated = host.status === 'host_isolated';
                const isFlowBlocked = host.status === 'flow_blocked';
                const isAttacking = host.status === 'attacking';
                const isSuspicious = host.status === 'suspicious';
                const isVerifying = host.status === 'verifying_recovery';

                const border =
                  isIsolated || isAttacking
                    ? '#EF4444'
                    : isFlowBlocked || isSuspicious || isVerifying
                      ? '#F59E0B'
                      : '#4ADE80';

                const bg =
                  isIsolated || isAttacking
                    ? '#2A1519'
                    : isFlowBlocked || isSuspicious || isVerifying
                      ? '#282013'
                      : '#172229';

                const statusLabel = isIsolated
                  ? 'HOST ISOLATED'
                  : isFlowBlocked
                    ? `FLOW BLOCKED (${host.active_blocks_count})`
                    : isAttacking
                      ? 'ATTACK DETECTED'
                      : isVerifying
                        ? 'VERIFYING RECOVERY'
                        : isSuspicious
                          ? 'SUSPICIOUS / DRY-RUN'
                          : 'CONNECTED';

                return (
                  <g
                    key={host.ip}
                    transform={`translate(${pos.x}, ${pos.y})`}
                    onClick={() => setSelectedHostIp(isSelected ? null : host.ip)}
                    className="cursor-pointer"
                  >
                    {(isAttacking || isIsolated) && (
                      <rect
                        x="-98"
                        y="-42"
                        width="196"
                        height="88"
                        rx="11"
                        fill="none"
                        stroke="#EF4444"
                        strokeWidth="2"
                        opacity="0.6"
                      >
                        <animate
                          attributeName="opacity"
                          values="0.2;0.85;0.2"
                          dur="1.4s"
                          repeatCount="indefinite"
                        />
                      </rect>
                    )}

                    <rect
                      x="-92"
                      y="-38"
                      width="184"
                      height="80"
                      rx="8"
                      fill={bg}
                      stroke={isSelected ? '#FFFFFF' : border}
                      strokeWidth={isSelected ? '2.2' : '1.6'}
                      filter={isAttacking || isIsolated ? 'url(#glowRed)' : undefined}
                    />
                    <text
                      x="0"
                      y="-14"
                      textAnchor="middle"
                      fill="#F8FAFC"
                      fontSize="12.5"
                      fontWeight="700"
                      fontFamily="monospace"
                    >
                      {host.label} ({host.ip})
                    </text>
                    <text
                      x="0"
                      y="3"
                      textAnchor="middle"
                      fill="#94A3B8"
                      fontSize="9.5"
                      fontFamily="monospace"
                    >
                      {host.mac || 'MAC learned'} · Port {host.port_no}
                    </text>
                    <text
                      x="0"
                      y="24"
                      textAnchor="middle"
                      fill={border}
                      fontSize="10"
                      fontWeight="700"
                      fontFamily="monospace"
                    >
                      ● {statusLabel}
                    </text>
                  </g>
                );
              })}

              {/* Empty Hosts Guidance */}
              {hosts.length === 0 && (
                <g transform="translate(450, 345)">
                  <rect
                    x="-210"
                    y="-32"
                    width="420"
                    height="64"
                    rx="8"
                    fill="#171B20"
                    stroke="#39414B"
                    strokeDasharray="5 4"
                  />
                  <text
                    x="0"
                    y="-5"
                    textAnchor="middle"
                    fill="#E0E5EB"
                    fontSize="11.5"
                    fontWeight="600"
                  >
                    No live Mininet hosts observed yet
                  </text>
                  <text
                    x="0"
                    y="15"
                    textAnchor="middle"
                    fill="#7F8996"
                    fontSize="10"
                    fontFamily="monospace"
                  >
                    Start Ryu + Mininet and run pingall to discover hosts dynamically
                  </text>
                </g>
              )}
            </svg>
          </div>
        </div>

        {/* Selected Host Inspector Drawer */}
        {selectedHost && (
          <div className="lg:col-span-4 bg-surface border border-surface-border rounded shadow-panel flex flex-col">
            <div className="px-4 py-3 border-b border-surface-border flex items-center justify-between bg-surface-subtle">
              <div className="flex items-center gap-2">
                <Monitor size={14} className="text-accent" />
                <span className="text-xs font-semibold uppercase tracking-wider text-text-primary">
                  Host {selectedHost.label} ({selectedHost.ip})
                </span>
              </div>
              <button
                onClick={() => setSelectedHostIp(null)}
                className="p-1 rounded text-text-muted hover:text-text-primary cursor-pointer"
                aria-label="Close host inspector"
              >
                <X size={14} />
              </button>
            </div>

            <div className="p-4 space-y-3 text-xs font-mono">
              <div className="grid grid-cols-2 gap-2">
                <div className="p-2 rounded bg-surface-subtle border border-surface-border">
                  <span className="text-[10px] text-text-muted block">MAC ADDRESS</span>
                  <span className="text-text-primary">{selectedHost.mac || '—'}</span>
                </div>
                <div className="p-2 rounded bg-surface-subtle border border-surface-border">
                  <span className="text-[10px] text-text-muted block">SWITCH PORT</span>
                  <span className="text-text-primary">
                    s1 / Port {selectedHost.port_no}
                  </span>
                </div>
              </div>

              <div className="p-2.5 rounded bg-surface-subtle border border-surface-border space-y-1">
                <div className="text-[10px] text-text-muted uppercase">Connection State</div>
                <div className="text-text-primary font-semibold uppercase">
                  {selectedHost.status.replace('_', ' ')}
                </div>
                {selectedHost.status === 'flow_blocked' && (
                  <div className="text-[10px] text-text-muted">
                    Specific 5-tuple flow(s) are blocked; other flows on this host remain active.
                  </div>
                )}
                {selectedHost.status === 'host_isolated' && (
                  <div className="text-[10px] text-status-threat">
                    Confirmed host-wide isolation rule installed on Open vSwitch.
                  </div>
                )}
                {selectedHost.status === 'verifying_recovery' && (
                  <div className="text-[10px] text-status-anomaly">
                    Block expired/unblocked. Waiting for live post-expiry traffic to confirm reachability.
                  </div>
                )}
              </div>

              {/* Active Blocked / Proposed Flows for this Host */}
              <div className="space-y-1.5">
                <div className="text-[10px] text-text-muted uppercase">
                  Active Flow Mitigations ({selectedHost.blocked_flows.length})
                </div>
                {selectedHost.blocked_flows.length > 0 ? (
                  selectedHost.blocked_flows.map(b => (
                    <div
                      key={b.id}
                      className="p-2.5 rounded bg-surface-subtle border border-surface-border space-y-1.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-text-primary text-[11px] truncate">{b.flow_key}</span>
                        <span
                          className={`text-[9px] px-1.5 py-0.5 rounded border ${
                            b.status === 'Blocked'
                              ? 'text-status-threat bg-status-threat-subtle border-status-threat-border'
                              : 'text-status-anomaly bg-status-anomaly-subtle border-status-anomaly-border'
                          }`}
                        >
                          {b.block_state}
                        </span>
                      </div>
                      <div className="flex items-center justify-between text-[10px] text-text-muted">
                        <span>
                          {b.attack_type} ({(b.rf_confidence * 100).toFixed(1)}%)
                        </span>
                        <button
                          onClick={() => handleQuickUnblock(b.id)}
                          disabled={unblockingId === b.id || b.unblock_requested}
                          className="text-accent hover:underline cursor-pointer disabled:opacity-50"
                        >
                          {b.unblock_requested ? 'Pending' : 'Unblock'}
                        </button>
                      </div>
                    </div>
                  ))
                ) : (
                  <div className="text-[11px] text-text-muted py-2">
                    No active blocks or proposals for this host.
                  </div>
                )}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* 4. Recent Detection Events & Mitigation / Recovery Log */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Recent Live Detections */}
        <div className="bg-surface border border-surface-border rounded shadow-panel overflow-hidden">
          <div className="px-4 py-2.5 border-b border-surface-border flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Activity size={13} className="text-accent" />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-text-primary">
                Recent Live Detections
              </h3>
            </div>
            <span className="text-[10px] font-mono text-text-muted">
              {recentEvents.length} events · ryu_controller/routesense.db
            </span>
          </div>

          {recentEvents.length > 0 ? (
            <div className="overflow-x-auto max-h-[260px]">
              <table className="w-full text-left text-xs border-collapse">
                <thead className="bg-surface-subtle sticky top-0 border-b border-surface-border text-text-muted font-mono uppercase text-[10px]">
                  <tr>
                    <th className="px-3 py-2 font-medium">Time</th>
                    <th className="px-3 py-2 font-medium">Flow</th>
                    <th className="px-3 py-2 font-medium">RF Class</th>
                    <th className="px-3 py-2 font-medium">Rate</th>
                    <th className="px-3 py-2 font-medium text-right">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-surface-border/60 font-mono text-[11px]">
                  {recentEvents.map(ev => (
                    <tr key={ev.id} className="hover:bg-surface-hover/70">
                      <td className="px-3 py-2 text-text-muted whitespace-nowrap">
                        {formatTime(ev.timestamp)}
                      </td>
                      <td className="px-3 py-2 text-text-primary whitespace-nowrap">
                        {ev.src_ip && ev.dst_ip
                          ? `${ev.src_ip}:${ev.src_port ?? 0} → ${ev.dst_ip}:${ev.dst_port ?? 0}`
                          : ev.flow_key || `#${ev.id}`}
                      </td>
                      <td className="px-3 py-2 whitespace-nowrap">
                        <span
                          className={`text-[10px] px-1.5 py-0.5 rounded border ${
                            ev.rf_prediction_class === 'BENIGN'
                              ? 'text-status-normal bg-status-normal-subtle border-status-normal-border'
                              : 'text-status-threat bg-status-threat-subtle border-status-threat-border'
                          }`}
                        >
                          {ev.rf_prediction_class}
                          {ev.rf_confidence != null ? ` ${(ev.rf_confidence * 100).toFixed(0)}%` : ''}
                        </span>
                      </td>
                      <td className="px-3 py-2 text-text-secondary whitespace-nowrap">
                        {ev.packets_per_sec.toFixed(1)} pps
                      </td>
                      <td className="px-3 py-2 text-right whitespace-nowrap">
                        <span
                          className={`text-[10px] ${
                            ev.overall_status === 'ATTACK_DETECTED'
                              ? 'text-status-threat'
                              : ev.overall_status === 'ANOMALY_DETECTED'
                                ? 'text-status-anomaly'
                                : 'text-status-normal'
                          }`}
                        >
                          {ev.overall_status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="py-8 text-center text-text-muted text-xs">
              No live controller detections recorded yet.
            </div>
          )}
        </div>

        {/* Recent Mitigation & Recovery Activity */}
        <div className="bg-surface border border-surface-border rounded shadow-panel overflow-hidden">
          <div className="px-4 py-2.5 border-b border-surface-border flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Shield size={13} className="text-status-normal" />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-text-primary">
                Mitigation &amp; Recovery Log
              </h3>
            </div>
            <span className="text-[10px] font-mono text-text-muted">
              {recentMitigations.length} actions · {recoveryEvents.length} recovered
            </span>
          </div>

          <div className="overflow-y-auto max-h-[260px] divide-y divide-surface-border/60">
            {recoveryEvents.map((rec, i) => (
              <div
                key={`rec-${i}`}
                className="px-3.5 py-2.5 flex items-center justify-between gap-2 bg-status-normal-subtle/30 text-xs font-mono"
              >
                <div className="flex items-center gap-2 min-w-0">
                  <CheckCircle2 size={13} className="text-status-normal shrink-0" />
                  <span className="text-text-primary truncate">{rec.message}</span>
                </div>
                <span className="text-[10px] text-status-normal shrink-0">
                  RECOVERED · {formatTime(rec.recovered_at)}
                </span>
              </div>
            ))}

            {recentMitigations.length > 0 ? (
              recentMitigations.map(m => (
                <div
                  key={m.id}
                  className="px-3.5 py-2.5 flex items-center justify-between gap-2 text-xs font-mono hover:bg-surface-hover/60"
                >
                  <div className="min-w-0">
                    <div className="text-text-primary text-[11px] truncate">
                      {m.src_ip}:{m.src_port} → {m.dst_ip}:{m.dst_port} ({m.attack_type})
                    </div>
                    <div className="text-[10px] text-text-muted truncate" title={m.reason}>
                      {m.action} · {m.reason}
                    </div>
                  </div>
                  <div className="text-right shrink-0 space-y-0.5">
                    <span
                      className={`text-[10px] px-1.5 py-0.5 rounded border inline-block ${
                        m.result === 'Blocked'
                          ? 'text-status-normal bg-status-normal-subtle border-status-normal-border'
                          : m.result === 'Proposed'
                            ? 'text-status-anomaly bg-status-anomaly-subtle border-status-anomaly-border'
                            : m.result === 'Failed'
                              ? 'text-status-threat bg-status-threat-subtle border-status-threat-border'
                              : 'text-text-secondary bg-surface-subtle border-surface-border'
                      }`}
                    >
                      {m.result}
                    </span>
                    <div className="text-[10px] text-text-dim">{formatTime(m.timestamp)}</div>
                  </div>
                </div>
              ))
            ) : (
              recoveryEvents.length === 0 && (
                <div className="py-8 text-center text-text-muted text-xs flex flex-col items-center gap-1.5">
                  <ShieldOff size={18} className="text-text-dim" />
                  <span>No mitigation or recovery actions logged yet.</span>
                </div>
              )
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

const KpiCard = ({
  label,
  value,
  subtext,
  valueColor = 'text-text-primary',
  accent,
}: {
  label: string;
  value: number;
  subtext: string;
  valueColor?: string;
  accent: string;
}) => (
  <div className="bg-surface border border-surface-border rounded p-3 shadow-panel flex flex-col justify-between relative overflow-hidden">
    <div className={`absolute top-0 left-0 right-0 h-[2px] ${accent}`} />
    <span className="text-[10px] font-medium uppercase tracking-wider text-text-muted">
      {label}
    </span>
    <div className={`text-xl font-bold font-mono tabular-nums mt-1 ${valueColor}`}>
      {value.toLocaleString()}
    </div>
    <div className="text-[10px] font-mono text-text-muted mt-1 truncate">{subtext}</div>
  </div>
);

export default NetworkTopology;

export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000';

export interface HealthResponse {
  status: string;
  models_loaded: boolean;
}

export interface Features {
  total_packets: number;
  total_bytes: number;
  duration_s: number;
  packets_per_sec: number;
  bytes_per_sec: number;
  avg_packet_size: number;
}

export interface EventResponse {
  id: number;
  timestamp: string;
  total_packets: number;
  total_bytes: number;
  duration_us: number;
  duration_s: number;
  packets_per_sec: number;
  bytes_per_sec: number;
  avg_packet_size: number;
  rf_prediction_class: string;
  rf_confidence?: number | null;
  anomaly_score: number;
  anomaly_threshold: number;
  is_anomaly: boolean;
  overall_status: string;
  is_simulated: boolean;
  src_ip?: string | null;
  dst_ip?: string | null;
  src_port?: number | null;
  dst_port?: number | null;
  protocol?: number | null;
  protocol_name?: string | null;
  flow_key?: string | null;
}

export interface MitigationConfig {
  mitigation_enabled: boolean;
  dry_run: boolean;
  rf_confidence_threshold: number;
  consecutive_windows: number;
  block_duration_sec: number;
  require_anomaly_support: boolean;
  updated_at: string;
}

export interface MitigationConfigUpdate {
  mitigation_enabled?: boolean;
  dry_run?: boolean;
  rf_confidence_threshold?: number;
  consecutive_windows?: number;
  block_duration_sec?: number;
  require_anomaly_support?: boolean;
}

export interface MitigationAction {
  id: number;
  timestamp: string;
  flow_key: string;
  canonical_key: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: number;
  protocol_name: string;
  source_mac: string;
  destination_mac: string;
  attack_type: string;
  detection_type: string;
  rf_confidence: number;
  anomaly_score: number;
  if_supported: boolean;
  consecutive_hits: number;
  mode: string;
  result: 'Proposed' | 'Blocked' | 'Failed' | 'Unblocked' | string;
  action: string;
  reason: string;
  block_duration_sec: number;
  expires_at?: string | null;
  dpid: string;
}

export interface BlockedFlow {
  id: number;
  flow_key: string;
  canonical_key: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: number;
  protocol_name: string;
  source_mac: string;
  destination_mac: string;
  attack_type: string;
  rf_confidence: number;
  anomaly_score: number;
  mode: string;
  status: string;
  dpid: string;
  cookie: number;
  created_at: string;
  expires_at?: string | null;
  unblocked_at?: string | null;
  unblock_requested: boolean;
}

export interface MitigationStats {
  total_attacks_detected: number;
  total_mitigation_actions: number;
  active_blocked_count: number;
  proposed_active_count: number;
  proposed_count: number;
  blocked_count: number;
  failed_count: number;
  unblocked_count: number;
  mitigation_enabled: boolean;
  dry_run: boolean;
}

export interface TopologySwitch {
  id: string;
  label: string;
  dpid: string;
  status: string;
  updated_at?: string | null;
}

export interface TopologyBlock extends BlockedFlow {
  scope: 'host_wide' | 'five_tuple';
  block_state: 'HOST ISOLATED' | 'FLOW BLOCKED' | 'DRY-RUN PROPOSED';
}

export interface TopologyHost {
  id: string;
  label: string;
  ip: string;
  mac: string;
  switch_dpid: string;
  port_no: number;
  status:
    | 'connected'
    | 'suspicious'
    | 'attacking'
    | 'flow_blocked'
    | 'host_isolated'
    | 'verifying_recovery'
    | 'disconnected';
  last_seen?: string | null;
  active_blocks_count: number;
  proposed_blocks_count: number;
  blocked_flows: TopologyBlock[];
}

export interface TopologyLink {
  id: string;
  source: string;
  target: string;
  host_ip: string;
  status:
    | 'normal'
    | 'suspicious'
    | 'attack'
    | 'flow_blocked'
    | 'host_isolated'
    | 'verifying_recovery';
  packets_per_sec: number;
  bytes_per_sec: number;
  total_packets: number;
  total_bytes: number;
  flow_count: number;
  direction: 'outbound' | 'inbound' | 'bidirectional' | 'idle';
}

export interface RecoveryEvent {
  host_ip: string;
  host_label: string;
  flow_key: string;
  unblocked_at: string;
  recovered_at: string;
  status: string;
  message: string;
}

export interface TopologyStats {
  total_devices: number;
  connected_devices: number;
  isolated_devices: number;
  flow_blocked_devices: number;
  active_attacks: number;
  total_monitored_flows: number;
  current_traffic_volume_bytes: number;
  mitigation_enabled: boolean;
  dry_run: boolean;
  total_attacks_detected: number;
  total_mitigation_actions: number;
  active_blocked_count: number;
  proposed_active_count: number;
}

export interface TopologyResponse {
  ryu_connected: boolean;
  controller: {
    name: string;
    endpoint: string;
    status: 'connected' | 'standby';
  };
  switches: TopologySwitch[];
  hosts: TopologyHost[];
  links: TopologyLink[];
  active_blocks: TopologyBlock[];
  recent_events: EventResponse[];
  recent_mitigations: MitigationAction[];
  recovery_events: RecoveryEvent[];
  stats: TopologyStats;
}

export const fetchHealth = async (): Promise<HealthResponse> => {
  const res = await fetch(`${API_BASE_URL}/api/health`);
  if (!res.ok) throw new Error('Health check failed');
  return res.json();
};

export const fetchEvents = async (): Promise<EventResponse[]> => {
  const res = await fetch(`${API_BASE_URL}/api/events?limit=100`);
  if (!res.ok) throw new Error('Failed to fetch events');
  return res.json();
};

export const simulateFlow = async (total_packets: number, total_bytes: number, duration_us: number) => {
  const res = await fetch(`${API_BASE_URL}/api/predict`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ total_packets, total_bytes, duration_us, is_simulated: true })
  });
  if (!res.ok) throw new Error('Simulation request failed');
  return res.json();
};

export const fetchMitigationConfig = async (): Promise<MitigationConfig> => {
  const res = await fetch(`${API_BASE_URL}/api/mitigation/config`);
  if (!res.ok) throw new Error('Failed to fetch mitigation configuration');
  return res.json();
};

export const updateMitigationConfig = async (
  updates: MitigationConfigUpdate
): Promise<MitigationConfig> => {
  const res = await fetch(`${API_BASE_URL}/api/mitigation/config`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(updates)
  });
  if (!res.ok) throw new Error('Failed to update mitigation configuration');
  return res.json();
};

export const fetchMitigationHistory = async (limit = 100): Promise<MitigationAction[]> => {
  const res = await fetch(`${API_BASE_URL}/api/mitigation/history?limit=${limit}`);
  if (!res.ok) throw new Error('Failed to fetch mitigation history');
  return res.json();
};

export const fetchBlockedFlows = async (): Promise<BlockedFlow[]> => {
  const res = await fetch(`${API_BASE_URL}/api/mitigation/blocked`);
  if (!res.ok) throw new Error('Failed to fetch blocked flows');
  return res.json();
};

export const unblockFlow = async (flowId: number): Promise<BlockedFlow> => {
  const res = await fetch(`${API_BASE_URL}/api/mitigation/unblock/${flowId}`, {
    method: 'POST'
  });
  if (!res.ok) throw new Error('Failed to unblock flow');
  return res.json();
};

export const fetchMitigationStats = async (): Promise<MitigationStats> => {
  const res = await fetch(`${API_BASE_URL}/api/mitigation/stats`);
  if (!res.ok) throw new Error('Failed to fetch mitigation statistics');
  return res.json();
};

export const fetchTopology = async (): Promise<TopologyResponse> => {
  const res = await fetch(`${API_BASE_URL}/api/topology`);
  if (!res.ok) throw new Error('Failed to fetch live topology state');
  return res.json();
};

export const recoverTopology = async (): Promise<{ status: string }> => {
  const res = await fetch(`${API_BASE_URL}/api/topology/recover`, {
    method: 'POST',
  });
  if (!res.ok) throw new Error('Failed to recover topology to normal state');
  return res.json();
};

export const resetTopology = async (): Promise<{ status: string }> => {
  const res = await fetch(`${API_BASE_URL}/api/topology/reset`, {
    method: 'POST',
  });
  if (!res.ok) throw new Error('Failed to reset all topology & event state');
  return res.json();
};

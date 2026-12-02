export type Counts = Record<string, number>;
export interface Summary {
  captures: number; packets: number; captured_bytes: number; alerts: number;
  protocols: Counts; severities: Counts;
}
export interface Capture {
  id: string; filename: string; imported_at: string; packets: number;
  captured_bytes: number; alert_count: number;
}
export interface Alert {
  status?: ReviewStatus; engine?: string; test?: boolean; received_at?: string; capture_id?: string; ordinal?: number; rule: string; severity: string;
  timestamp: string; source: string | null; destination: string | null;
  observed: string | number; threshold: number | null; window_seconds: number | null;
}
export interface Report {
  source?: 'live' | 'snort' | 'synthetic'; window_start?: string; sensor_dropped_packets?: number; sensor_late_packets?: number;
  packets: number; captured_bytes: number; alert_count: number; alerts: Alert[];
  detection_skipped_timestamps: number; protocols: Counts; source_ips: Counts;
  destination_ips: Counts; tcp_flags: Counts; tcp_destination_ports: Counts;
  arp_operations: Counts; icmp_types: Counts;
}
export type CaptureDetail = Capture & { report: Report };
export async function get<T>(path: string, params: Record<string, string | number> = {}): Promise<T> {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) if (value !== '') query.set(key, String(value));
  const response = await fetch('/api/' + path + (query.size ? '?' + query.toString() : ''), { cache: 'no-store' });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(typeof body.detail === 'string' ? body.detail : 'Request failed (' + response.status + ')');
  }
  return response.json() as Promise<T>;
}

export type ReviewStatus = 'new' | 'investigating' | 'resolved' | 'false_positive';
export interface Sensor {engine: string; status: string; updated_at: string | null}
export interface TrafficPoint {window_start: string; packets: number; packets_per_second: number; captured_bytes: number; dropped: number}
export async function reviewAlert(id: string, ordinal: number, status: ReviewStatus) {
  const response = await fetch('/api/alerts/'+encodeURIComponent(id)+'/'+ordinal+'/review', {
    method:'PATCH', headers:{'Content-Type':'application/json','X-Aegis-Local':'1'}, body:JSON.stringify({status})
  });
  if(!response.ok) throw new Error('Review update failed ('+response.status+')');
}

import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { get, type Summary, type Capture, type CaptureDetail, type Alert, type Counts } from './api';
import './style.css';

const number = (value: number) => value.toLocaleString('en-US');
const date = (value: string) => new Date(value).toLocaleString('en-GB');
const ruleName = (value: string) => value.replaceAll('_', ' ');
const PAGE = 20;
const colors = ['#62c5b4', '#78a9e8', '#d2a967', '#b69add', '#8e9ba8', '#df8799'];

function Bars({ counts, empty = 'No data recorded.' }: { counts: Counts; empty?: string }) {
  const rows = Object.entries(counts).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const total = rows.reduce((sum, [, count]) => sum + count, 0);
  return rows.length ? <div className="bars">{rows.map(([name, count], i) =>
    <div key={name} className="bar-row">
      <div className="bar-label"><span>{name}</span><strong>{number(count)} <small>({total ? (100 * count / total).toFixed(1) : '0'}%)</small></strong></div>
      <div className="track"><div style={{ width: (total ? 100 * count / total : 0) + '%', background: colors[i % colors.length] }} /></div>
    </div>)}</div> : <p className="empty">{empty}</p>;
}

function AlertTable({ alerts, onCapture }: { alerts: Alert[]; onCapture?: (id: string) => void }) {
  if (!alerts.length) return <p className="empty">No alerts match this view. This does not establish that the network is safe.</p>;
  return <div className="table-scroll"><table><thead><tr><th>Rule / severity</th><th>Source → destination</th><th>Evidence</th><th>Time</th></tr></thead><tbody>
    {alerts.map((a, i) => <tr key={(a.capture_id || '') + ':' + (a.ordinal ?? i)}>
      <td><span className={'severity ' + a.severity}>{a.severity}</span><strong className="rule">{ruleName(a.rule)}</strong></td>
      <td><span className="mono">{a.source || '—'}</span><small className="block">→ {a.destination || '—'}</small></td>
      <td>{a.observed}{a.threshold !== null && <small className="block">Threshold {a.threshold} / {a.window_seconds}s</small>}</td>
      <td>{date(a.timestamp)}{a.capture_id && onCapture && <button className="link block" onClick={() => onCapture(a.capture_id!)}>View capture</button>}</td>
    </tr>)}
  </tbody></table></div>;
}

function App() {
  const [tab, setTab] = useState<'overview' | 'captures' | 'alerts'>('overview');
  const [summary, setSummary] = useState<Summary | null>(null);
  const [health, setHealth] = useState('');
  const [rows, setRows] = useState<Capture[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [protocol, setProtocol] = useState('');
  const [severity, setSeverity] = useState('');
  const [rule, setRule] = useState('');
  const [ip, setIp] = useState('');
  const [page, setPage] = useState(0);
  const [revision, setRevision] = useState(0);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [selected, setSelected] = useState<string | null>(null);
  const [detail, setDetail] = useState<CaptureDetail | null>(null);
  const [detailError, setDetailError] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [updated, setUpdated] = useState('');

  useEffect(() => {
    let active = true;
    setLoading(true); setError('');
    const captureParams: Record<string, string | number> = tab === 'captures' ? { protocol, ip: ip.trim(), limit: PAGE, offset: page * PAGE } : { limit: 5 };
    const alertParams: Record<string, string | number> = tab === 'alerts' ? { severity, rule, ip: ip.trim(), limit: PAGE, offset: page * PAGE } : { limit: 5 };
    Promise.all([get<Summary>('summary'), get<{database: string}>('health'),
      get<Capture[]>('captures', captureParams), get<Alert[]>('alerts', alertParams)])
      .then(([s, h, c, a]) => {
        if (!active) return;
        setSummary(s); setHealth(h.database); setRows(c); setAlerts(a);
        setUpdated(new Date().toLocaleTimeString('en-GB'));
      }).catch(e => { if (active) setError(e instanceof Error ? e.message : 'Could not load reports.'); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [tab, page, protocol, severity, rule, ip, revision]);

  useEffect(() => {
    let active = true;
    setDetail(null); setDetailError('');
    if (selected) get<CaptureDetail>('captures/' + encodeURIComponent(selected))
      .then(data => { if (active) setDetail(data); })
      .catch(e => { if (active) setDetailError(String(e.message || e)); });
    return () => { active = false; };
  }, [selected, revision]);

  useEffect(() => {
    if (!autoRefresh || selected || loading) return;
    const timer = window.setTimeout(() => setRevision(v => v + 1), 5000);
    return () => window.clearTimeout(timer);
  }, [autoRefresh, selected, loading, revision]);

  function navigate(next: typeof tab) {
    setTab(next); setPage(0); setIp(''); setProtocol(''); setSeverity(''); setRule(''); setSelected(null);
  }

  return <div className="shell">
    <aside><div className="brand"><div className="mark">N</div><div><strong>Network Lab</strong><small>Security monitor</small></div></div>
      <div className="nav-label">WORKSPACE</div>
      {(['overview', 'captures', 'alerts'] as const).map((item, i) =>
        <button key={item} className={'nav ' + (tab === item ? 'active' : '')} onClick={() => navigate(item)}><span aria-hidden="true">{['▦', '▤', '◇'][i]}</span>{item[0].toUpperCase() + item.slice(1)}</button>)}
      <div className="aside-bottom"><div className="mode"><span className="dot"/> Local monitoring</div><small>Local reports · Read-only</small><a href="/docs">API documentation ↗</a></div>
    </aside>
    <main>
      <header><div><div className="eyebrow">CYBERSECURITY NETWORK LAB</div><h1>{tab === 'overview' ? 'Network overview' : tab === 'captures' ? 'Capture history' : 'Security alerts'}</h1><p>Explore stored captures, live windows and detection results.</p></div>
        <div className="header-actions"><span className="status"><span className={'dot ' + (error ? 'bad' : '')}/>{error ? 'API error' : health ? health : 'Connecting'}</span><label className="auto-refresh"><input type="checkbox" checked={autoRefresh} onChange={e => setAutoRefresh(e.target.checked)}/> Auto refresh</label><button onClick={() => setRevision(v => v + 1)} disabled={loading}>↻ Refresh</button></div>
      </header>
      {error && <div role="alert" className="error">{error}. Refresh to retry. Displayed data may be stale.</div>}
      {loading && <p role="status" className="loading">Loading reports…</p>}
      {summary && <div className="metrics">{[['Stored reports', summary.captures], ['Packets analyzed', summary.packets], ['Captured bytes', summary.captured_bytes], ['Detection alerts', summary.alerts]].map(([label, count]) => <section key={label} className="metric"><small>{label}</small><strong>{number(Number(count))}</strong></section>)}</div>}
      {tab === 'overview' && summary && <div className="columns">
        <section className="panel"><div className="panel-heading"><h2>Protocol distribution</h2><small>All stored reports</small></div><Bars counts={summary.protocols}/></section>
        <section className="panel"><div className="panel-heading"><h2>Alert severity</h2><small>Rule-based detections</small></div><Bars counts={summary.severities} empty="No alerts recorded in stored reports."/></section>
      </div>}
      {tab !== 'alerts' && <section className="panel"><div className="panel-heading"><h2>{tab === 'overview' ? 'Recent reports' : 'Stored reports'}</h2>{tab === 'overview' && <button className="link" onClick={() => navigate('captures')}>View all →</button>}</div>
        {tab === 'captures' && <div className="filters"><label>Protocol<select value={protocol} onChange={e => {setProtocol(e.target.value); setPage(0);}}><option value="">All protocols</option>{Object.keys(summary?.protocols || {}).sort().map(p => <option key={p}>{p}</option>)}</select></label><label>IP address<input value={ip} onChange={e => {setIp(e.target.value); setPage(0);}} placeholder="IPv4 or IPv6"/></label></div>}
        {rows.length ? <div className="table-scroll"><table><thead><tr><th>Capture</th><th>Packets</th><th>Bytes</th><th>Alerts</th><th>Imported</th></tr></thead><tbody>{rows.map(c => <tr key={c.id}><td><button className="link filename" onClick={() => setSelected(c.id)}>{c.filename}</button><small className="block mono">{c.id.slice(0, 12)}</small></td><td>{number(c.packets)}</td><td>{number(c.captured_bytes)}</td><td>{number(c.alert_count)}</td><td>{date(c.imported_at)}</td></tr>)}</tbody></table></div> : <p className="empty">No reports match this view. Import a capture or run the live sensor.</p>}
        {tab === 'captures' && <div className="pager"><button disabled={page === 0 || loading} onClick={() => setPage(p => p - 1)}>Previous</button><small>Page {page + 1}</small><button disabled={rows.length < PAGE || loading} onClick={() => setPage(p => p + 1)}>Next</button></div>}
      </section>}
      {tab !== 'captures' && <section className="panel"><div className="panel-heading"><h2>{tab === 'overview' ? 'Recent detections' : 'Detection history'}</h2>{tab === 'overview' && <button className="link" onClick={() => navigate('alerts')}>View all →</button>}</div>
        {tab === 'alerts' && <div className="filters"><label>Severity<select value={severity} onChange={e => {setSeverity(e.target.value);setPage(0);}}><option value="">All severities</option>{['low','medium','high'].map(s => <option key={s}>{s}</option>)}</select></label><label>Rule<select value={rule} onChange={e => {setRule(e.target.value);setPage(0);}}><option value="">All rules</option>{['possible_port_scan','high_icmp_echo_rate','high_tcp_syn_rate','arp_mapping_changed','high_traffic_volume'].map(r => <option key={r} value={r}>{ruleName(r)}</option>)}</select></label><label>IP address<input placeholder="IPv4 or IPv6" value={ip} onChange={e => {setIp(e.target.value);setPage(0);}}/></label></div>}
        <AlertTable alerts={alerts} onCapture={setSelected}/>
        {tab === 'alerts' && <div className="pager"><button disabled={page === 0 || loading} onClick={() => setPage(p => p - 1)}>Previous</button><small>Page {page + 1}</small><button disabled={alerts.length < PAGE || loading} onClick={() => setPage(p => p + 1)}>Next</button></div>}
      </section>}
      <footer>Stored report statistics · Auto refresh does not indicate sensor status · {updated ? 'Last refreshed ' + updated : 'Not refreshed'}</footer>
    </main>
    {selected && <div className="overlay" onClick={() => setSelected(null)}><section role="dialog" aria-modal="true" aria-label="Capture detail" className="drawer" onClick={e => e.stopPropagation()}><div className="panel-heading"><h2>Capture detail</h2><button autoFocus onClick={() => setSelected(null)}>Close</button></div>
      {detailError ? <p role="alert" className="error">{detailError}</p> : detail ? <><h3 className="filename">{detail.filename}</h3>{detail.report.source === "live" && <p className="muted">Live window · {date(detail.report.window_start!)} · {detail.report.sensor_dropped_packets ?? 0} cap drops · {detail.report.sensor_late_packets ?? 0} late/invalid</p>}<p className="muted">{number(detail.packets)} packets · {number(detail.captured_bytes)} bytes · {detail.alert_count} alerts</p>
        {([['Protocols',detail.report.protocols],['Source IPs',detail.report.source_ips],['Destination IPs',detail.report.destination_ips],['TCP flags',detail.report.tcp_flags],['TCP destination ports',detail.report.tcp_destination_ports],['ARP operations',detail.report.arp_operations],['ICMP types',detail.report.icmp_types]] as [string,Counts][]).map(([label,counts]) => <section className="detail-section" key={label}><h3>{label}</h3><Bars counts={counts}/></section>)}
        <h3>Detections</h3><AlertTable alerts={detail.report.alerts}/><p className="muted">Skipped detection timestamps: {detail.report.detection_skipped_timestamps}</p></> : <p>Loading capture…</p>}
    </section></div>}
  </div>;
}

createRoot(document.getElementById('root')!).render(<App />);

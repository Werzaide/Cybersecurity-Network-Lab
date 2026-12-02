<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { get, type Summary, type Capture, type CaptureDetail, type Alert, type Sensor, type TrafficPoint, type ReviewStatus, reviewAlert } from './api';

const tab = ref('Overview'), summary = ref<Summary|null>(null), health = ref('');
const reports = ref<Capture[]>([]), alerts = ref<Alert[]>([]), recent = ref<Alert[]>([]);
const detail = ref<CaptureDetail|null>(null), detailError = ref(''), error = ref('');
const protocol = ref(''), ip = ref(''), severity = ref(''), rule = ref(''), offset = ref(0);
const sensors = ref<Sensor[]>([]), traffic = ref<TrafficPoint[]>([]), reviewFilter = ref('');
const reviewError = ref('');
const statuses: ReviewStatus[] = ['new','investigating','resolved','false_positive'];
const maxRate = computed(()=>Math.max(1,...traffic.value.map(p=>p.packets_per_second)));
const unread = computed(()=>recent.value.filter(a=>a.status==='new').length);
const loading = ref(false), last = ref(''), auto = ref(true);
const toasts = ref<{id:string; text:string}[]>([]);
const seen = new Set<string>();
let initialized = false, timer: ReturnType<typeof setInterval>|undefined, request = 0, detailRequest = 0;
const fmt = (n:number) => n.toLocaleString('en-US');
const date = (s:string) => new Date(s).toLocaleString('en-GB');
const pretty = (s:string) => s.replaceAll('_',' ');
const key = (a:Alert) => (a.capture_id || '') + ':' + a.ordinal;
const engine = (a:Alert) => a.engine === 'snort' ? 'SNORT' : 'SCAPY';
const protocols = computed(() => Object.entries(summary.value?.protocols || {}).sort((a,b)=>b[1]-a[1]));
const metrics = computed(() => [
  ['REPORTS', summary.value?.captures ?? 0, 'Stored records'],
  ['PACKETS', summary.value?.packets ?? 0, 'Analyzed frames'],
  ['BYTES', summary.value?.captured_bytes ?? 0, 'Captured volume'],
  ['DETECTIONS', summary.value?.alerts ?? 0, 'Rule matches']
] as [string,number,string][]);
const colors = ['#6b8cff','#37c7d9','#a58bf8','#e5b46d','#82a7b6'];
const segments = computed(() => {
  const total = protocols.value.reduce((sum,[,n])=>sum+n,0);
  let start=0;
  const parts=protocols.value.map(([,n],i)=>{const end=start+(total?100*n/total:0);const part=colors[i%colors.length]+' '+start+'% '+end+'%';start=end;return part;});
  return parts.length ? 'conic-gradient('+parts.join(',')+')' : '#25334a';
});
async function refresh(){
  const seq=++request; loading.value=true; error.value='';
  const c:Record<string,string|number> = tab.value==='Captures'?{protocol:protocol.value,ip:ip.value.trim(),limit:20,offset:offset.value}:{limit:5};
  const a:Record<string,string|number> = tab.value==='Alerts'?{severity:severity.value,rule:rule.value,ip:ip.value.trim(),status:reviewFilter.value,limit:20,offset:offset.value}:{limit:5};
  try{
    const [s,h,r,d,n,se,tr] = await Promise.all([get<Summary>('summary'),get<{database:string}>('health'),get<Capture[]>('captures',c),get<Alert[]>('alerts',a),get<Alert[]>('detections/recent'),get<Sensor[]>('sensors'),get<TrafficPoint[]>('traffic')]);
    if(seq!==request)return;
    summary.value=s; health.value=h.database; reports.value=r; alerts.value=d; recent.value=n; sensors.value=se; traffic.value=tr;
    const fresh=n.filter(x=>!seen.has(key(x)));
    if(initialized && fresh.length){
      const first=fresh[0];
      toasts.value=[{id:key(first),text:fresh.length+' new detection(s) · '+engine(first)+' · '+pretty(first.rule)},...toasts.value].slice(0,4);
    }
    for(const x of n)seen.add(key(x));
    if(seen.size>2000){seen.clear();for(const x of n)seen.add(key(x));}
    initialized=true; last.value=new Date().toLocaleTimeString('en-GB');
  }catch(e){if(seq===request)error.value=e instanceof Error?e.message:String(e);}
  finally{if(seq===request)loading.value=false;}
}
async function updateReview(a:Alert,event:Event){
  const target=event.target as HTMLSelectElement;
  if(!a.capture_id || a.ordinal===undefined)return;
  reviewError.value='';
  try{await reviewAlert(a.capture_id,a.ordinal,target.value as ReviewStatus);await refresh();}
  catch(e){reviewError.value=String(e);target.value=a.status||'new';}
}
function navigate(name:string){tab.value=name;offset.value=0;ip.value='';protocol.value='';severity.value='';rule.value='';reviewFilter.value='';detail.value=null;detailRequest++; }
async function openCapture(id:string){const seq=++detailRequest;detailError.value='';try{const result=await get<CaptureDetail>('captures/'+encodeURIComponent(id));if(seq===detailRequest)detail.value=result;}catch(e){if(seq===detailRequest)detailError.value=String(e);}}
function closeDetail(){detailRequest++;detail.value=null;}
function page(delta:number){offset.value=Math.max(0,offset.value+delta*20);}
watch([tab,protocol,ip,severity,rule,offset,reviewFilter],()=>{void refresh();});
onMounted(()=>{void refresh();timer=setInterval(()=>{if(auto.value&&!loading.value)void refresh();},3000);});
onUnmounted(()=>{if(timer)clearInterval(timer);request++;detailRequest++;});
</script>

<template>
<div class="shell">
  <aside class="rail">
    <div class="brand"><div class="logo">◈</div><div><b>AEGIS<span>.</span></b><small>NETWORK LAB</small></div></div>
    <p class="navtitle">OPERATIONS</p>
    <button v-for="(name,i) in ['Overview','Captures','Alerts']" :key="name" :class="['nav', {active:tab===name}]" @click="navigate(name)"><span>{{ ['▥','⌗','◇'][i] }}</span>{{name}}<b v-if="name==='Alerts'">{{unread}}</b></button>
    <div class="railfoot"><span class="tag">LOCAL LAB</span><p>192.168.77.0 / 24</p><a href="/docs">API reference ↗</a><a class="export" href="/api/export" download>Export JSON ↧</a></div>
  </aside>
  <main>
    <header><div><div class="eyebrow">SECURITY OPERATIONS / {{tab.toUpperCase()}}</div><h1>{{tab==='Overview'?'Network intelligence':tab==='Captures'?'Traffic records':'Detection center'}}</h1><p>Observe. Investigate. Respond.</p></div><div class="actions"><span :class="['connection',{bad:error}]"><i></i>{{error?'API unavailable':health?'API connected · '+health:'Connecting'}}</span><button @click="refresh" :disabled="loading">↻ Refresh</button></div></header>
    <div v-if="error" class="error" role="alert">{{error}} · Data may be stale.</div>
    <div v-if="reviewError" class="error" role="alert">{{reviewError}}</div>
    <div v-if="detailError" class="error" role="alert">{{detailError}}</div>
    <div class="metrics" v-if="summary">
      <article v-for="(m,i) in metrics" :key="m[0]" class="metric"><div class="metric-top">{{m[0]}}<span>{{['▤','⌁','▧','◇'][i]}}</span></div><strong>{{fmt(m[1])}}</strong><small>{{m[2]}}</small></article>
    </div>
    <div v-if="tab==='Overview'" class="sensorgrid">
      <article v-for="s in sensors" :key="s.engine" class="panel sensor"><div><span class="eyebrow">SENSOR HEARTBEAT</span><h2>{{s.engine==='snort'?'Snort 3':'Scapy IDS'}}</h2><small>{{s.updated_at?date(s.updated_at):'No heartbeat recorded'}}</small></div><span :class="['sensor-state',s.status]">● {{s.status.toUpperCase()}}</span></article>
    </div>
    <section v-if="tab==='Overview'" class="panel">
      <div class="sectionhead"><div><h2>Live traffic</h2><p>Analyzed packets per second, averaged over recorded 10-second windows</p></div><span class="tag">LAST {{traffic.length}} WINDOWS</span></div>
      <div v-if="traffic.length" class="traffic-chart" role="img" aria-label="Packet rates for recorded live windows">
        <div v-for="(p,i) in traffic" :key="p.window_start+i" class="traffic-column" :title="date(p.window_start)+' · '+p.packets_per_second+' packets/s · '+p.dropped+' dropped'"><div class="traffic-bar" :style="{height:(p.packets_per_second/maxRate*100)+'%'}"></div></div>
      </div>
      <div v-if="traffic.length" class="traffic-axis"><span>{{date(traffic[0].window_start)}}</span><span>{{maxRate.toFixed(1)}} pkt/s max</span><span>{{date(traffic[traffic.length-1].window_start)}}</span></div>
      <p class="note">{{traffic.length?'Recorded windows only; idle gaps are not represented.':'No live traffic windows yet. Start the sensors and generate normal lab traffic.'}}</p>
    </section>
    <div v-if="tab==='Overview'" class="topgrid">
      <section class="panel"><div class="sectionhead"><div><h2>Protocol composition</h2><p>Observed packet distribution</p></div><span class="tag">CUMULATIVE</span></div><div class="composition"><div class="donut" :style="{background:segments}"><div><strong>{{fmt(summary?.packets ?? 0)}}</strong><small>PACKETS</small></div></div><div class="legend"><div v-for="([name,n],i) in protocols" :key="name"><i :style="{background:colors[i%colors.length]}"></i><span>{{name}}</span><b>{{fmt(n)}}</b></div><p v-if="!protocols.length">No captured traffic yet.</p></div></div></section>
      <section class="panel"><div class="sectionhead"><div><h2>Detection severity</h2><p>Matches across stored reports</p></div><span class="tag">IDS</span></div><div class="severityrow" v-for="s in ['high','medium','low']" :key="s"><span :class="s">{{s.toUpperCase()}}</span><div class="track"><div :class="s" :style="{width:((summary?.severities[s] ?? 0)/(summary?.alerts || 1)*100)+'%'}"></div></div><strong>{{summary?.severities[s] ?? 0}}</strong></div><p class="note">No alert is proof of an intrusion. Investigate the evidence.</p></section>
    </div>
    <section v-if="tab!=='Captures'" class="panel">
      <div class="sectionhead"><div><h2>{{tab==='Alerts'?'Incident review':'Notification center'}}</h2><p>{{tab==='Alerts'?'Filter all stored detections':'Latest live and Snort detections'}}</p></div><span class="tag">AUTO UPDATE <input type="checkbox" v-model="auto" aria-label="Auto update"></span></div>
      <div class="filters" v-if="tab==='Alerts'"><select v-model="severity" @change="offset=0"><option value="">All severities</option><option>high</option><option>medium</option><option>low</option></select><select v-model="reviewFilter" @change="offset=0"><option value="">All review states</option><option v-for="s in statuses" :key="s" :value="s">{{pretty(s)}}</option></select><input v-model.lazy="rule" @change="offset=0" placeholder="Exact rule ID"><input v-model.lazy="ip" @change="offset=0" placeholder="IP address"></div>
      <div class="scroll"><table><thead><tr><th>ENGINE / RULE</th><th>SEVERITY</th><th>SOURCE → DESTINATION</th><th>EVIDENCE</th><th>TIME</th><th>REVIEW</th></tr></thead><tbody><tr v-for="a in (tab==='Alerts'?alerts:recent.slice(0,5))" :key="key(a)"><td><small>{{engine(a)}} {{a.test?'· TEST':''}}</small><br><button class="link" v-if="a.capture_id" @click="openCapture(a.capture_id)">{{pretty(a.rule)}}</button></td><td><span :class="['pill',a.severity]">{{a.severity}}</span></td><td class="mono">{{a.source||'—'}}<br>→ {{a.destination||'—'}}</td><td>{{a.observed}}</td><td>{{date(a.timestamp)}}</td><td><select :aria-label="'Review '+a.rule" :value="a.status||'new'" @change="updateReview(a,$event)"><option v-for="s in statuses" :key="s" :value="s">{{pretty(s)}}</option></select></td></tr></tbody></table><div class="empty" v-if="!(tab==='Alerts'?alerts:recent).length">◇<p>No detections in this view.</p><small>Monitoring visibility depends on the running sensors.</small></div></div>
      <div class="pager" v-if="tab==='Alerts'"><button @click="page(-1)" :disabled="!offset">Previous</button><span>{{offset/20+1}}</span><button @click="page(1)" :disabled="alerts.length<20">Next</button></div>
    </section>
    <section v-if="tab!=='Alerts'" class="panel"><div class="sectionhead"><div><h2>{{tab==='Captures'?'Capture history':'Recent records'}}</h2><p>Imported captures, live windows and Snort alert-only records</p></div><button v-if="tab==='Overview'" @click="navigate('Captures')">All records →</button></div>
      <div class="filters" v-if="tab==='Captures'"><select v-model="protocol" @change="offset=0"><option value="">All protocols</option><option v-for="[name] in protocols" :key="name">{{name}}</option></select><input v-model.lazy="ip" @change="offset=0" placeholder="IP address"></div>
      <div class="scroll"><table><thead><tr><th>RECORD</th><th>PACKETS</th><th>BYTES</th><th>ALERTS</th><th>RECEIVED</th></tr></thead><tbody><tr v-for="r in reports" :key="r.id"><td><button class="link" @click="openCapture(r.id)">{{r.filename}}</button></td><td>{{fmt(r.packets)}}</td><td>{{fmt(r.captured_bytes)}}</td><td>{{r.alert_count}}</td><td>{{date(r.imported_at)}}</td></tr></tbody></table><p v-if="!reports.length" class="note">No matching records.</p></div>
      <div class="pager" v-if="tab==='Captures'"><button @click="page(-1)" :disabled="!offset">Previous</button><span>{{offset/20+1}}</span><button @click="page(1)" :disabled="reports.length<20">Next</button></div>
    </section>
    <footer>LOCAL MONITORING · Heartbeats show processing-loop liveness, not capture coverage <span>Refreshed {{last||'—'}}</span></footer>
  </main>
  <div class="toaststack" aria-live="polite"><div class="toast" v-for="t in toasts" :key="t.id"><b>◇ New detection</b><button @click="toasts=toasts.filter(x=>x.id!==t.id)" aria-label="Dismiss">×</button><p>{{t.text}}</p><button @click="navigate('Alerts');toasts=[]">Investigate →</button></div></div>
  <div v-if="detail" class="overlay" @click.self="closeDetail"><section class="drawer" role="dialog" aria-modal="true" aria-label="Record details"><div class="sectionhead"><h2>Record details</h2><button @click="closeDetail">Close</button></div><h3>{{detail.filename}}</h3><p class="note">{{detail.report.source||'imported'}} · {{detail.packets}} packets · {{detail.alert_count}} alerts</p><div v-for="field in ['protocols','source_ips','destination_ips','tcp_flags','tcp_destination_ports','arp_operations','icmp_types'] as const" :key="field" class="detail"><h3>{{pretty(field)}}</h3><div v-for="(n,k) in detail.report[field]" :key="k" class="pair"><span>{{k}}</span><b>{{n}}</b></div><small v-if="!Object.keys(detail.report[field]).length">No data</small></div><h3>Detections</h3><p v-for="(a,i) in detail.report.alerts" :key="i">{{engine(a)}} · {{a.severity}} · {{pretty(a.rule)}} · {{a.observed}}</p><p v-if="!detail.report.alerts.length">No detections</p></section></div>
</div>
</template>

"""Windows localhost dashboard. Read-only, no private key access or firewall commands."""
import json, urllib.request
from datetime import datetime, timezone
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT=Path(__file__).resolve().parent
RUNTIME=ROOT/'runtime'
FEED='http://127.0.0.1:8765/snapshot'

def pki_inventory():
    rows=[]; errors=[]
    try:
        from pki.authority import validate_leaf, certificate_is_revoked, _load_cert, PKI, ISSUING, LEAVES
        now=datetime.now(timezone.utc)
        files=[(PKI/'root-ca.pem','root'),(ISSUING/'issuing-ca.pem','issuing'),(LEAVES/'portal.pem','server'),(LEAVES/'document-signer.pem','document')]
        files += [(LEAVES/f'branch-{slug}.pem','client') for slug in ('mohammadpur','banasree','jatrabari','dhanmondi')]
        for path,usage in files:
            try:
                c=_load_cert(path)
                days=(c.not_valid_after_utc-now).days
                if usage in ('root','issuing'):
                    issuer=c if usage=='root' else _load_cert(PKI/'root-ca.pem')
                    c.verify_directly_issued_by(issuer)
                    reason='CA signature valid; validity checked separately'
                    status='CA valid period' if c.not_valid_before_utc<=now<=c.not_valid_after_utc else 'CA outside validity'
                else:
                    ok,reason=validate_leaf(c,usage)
                    status='Valid (project policy)' if ok else ('Revoked' if reason=='certificate_revoked' else 'Rejected / unknown')
                rows.append({'certificate':path.name,'usage':usage,'days':days,'expiry':c.not_valid_after_utc.isoformat(),'status':status,'reason':reason,'warning':0<=days<=30,'serial':format(c.serial_number,'x')})
            except Exception as e: rows.append({'certificate':path.name,'usage':usage,'status':'Unavailable','reason':type(e).__name__+': '+str(e)[:160]})
    except Exception as e: errors.append('PKI unavailable: '+str(e)[:180])
    return rows,errors

def audit():
    p=RUNTIME/'audit'/'security-events.jsonl'
    if not p.exists(): return [],'Audit file not found'
    try:
        from collections import deque
        with p.open(encoding='utf-8') as f: lines=deque(f,maxlen=40)
        out=[]
        for line in lines:
            try: e=json.loads(line)
            except ValueError: continue
            out.append({k:e.get(k) for k in ('timestamp_utc','event','reason','branch','serial')})
        return out,None
    except OSError as e: return [],str(e)

def read_state():
    try:
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(FEED,timeout=3) as r: soc=json.loads(r.read(2_000_000))
        age=(datetime.now(timezone.utc)-datetime.fromisoformat(soc['captured_utc'])).total_seconds()
        soc['age_seconds']=round(age,1); soc['fresh']=-10<=age<=25
    except Exception as e: soc={'fresh':False,'error':str(e),'test_policy':'unknown'}
    certs,errors=pki_inventory(); logs,audit_error=audit()
    return {'dashboard_utc':datetime.now(timezone.utc).isoformat(),'soc':soc,'certificates':certs,'pki_errors':errors,'audit':logs,'audit_error':audit_error,'pdf_artifacts':[{ 'file':n,'present':(RUNTIME/n).is_file()} for n in ('sample-report.pdf','sample-report.signed.pdf','sample-report.tampered.pdf')]}

HTML='''<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Dhrubotara | Security Operations</title><style>
:root{color-scheme:dark;--bg:#101a26;--panel:#182635;--line:#304454;--muted:#a4b5c7;--good:#68d3ad;--warn:#f1bf72}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:#eef4fb;font:14px system-ui,Arial,sans-serif}main{max-width:1320px;margin:auto;padding:24px}header{display:flex;justify-content:space-between;gap:20px;align-items:center;border-bottom:1px solid var(--line);padding-bottom:16px}h1{font-size:25px;margin:4px 0}h2{font-size:17px;margin:0 0 13px}p{margin:5px 0;color:var(--muted)}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin:18px 0}.card,section{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:16px;min-width:0}.value{font-size:22px;font-weight:650;margin-top:6px}.good{color:var(--good)}.warn{color:var(--warn)}section{margin:12px 0}.scroll{overflow:auto}table{border-collapse:collapse;width:100%;font-size:13px}td,th{text-align:left;padding:9px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--muted);font-weight:500}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px;max-height:260px;overflow:auto;margin:0}a{color:#b3dcfa}small{color:var(--muted)}.split{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:12px}footer{color:var(--muted);padding:12px 0} </style></head><body><main><header><div><small>ACADEMIC LAB / READ-ONLY MONITORING</small><h1>Dhrubotara Security Operations Center</h1><p>PKI inventory • IDS events • firewall response evidence</p></div><a href="/export">Export current JSON evidence</a></header><p id="fresh">Connecting to data sources…</p><div class="grid"><div class="card"><small>UFW firewall</small><div class="value" id="fw">Unknown</div></div><div class="card"><small>Suricata IDS service</small><div class="value" id="ids">Unknown</div></div><div class="card"><small>Test policy • TCP 8081</small><div class="value" id="policy">Unknown</div></div><div class="card"><small>Recent lab alerts shown</small><div class="value" id="alertsN">—</div></div><div class="card"><small>Recent matching block logs shown</small><div class="value" id="blocksN">—</div></div></div><section><h2>IDS security event timeline</h2><p>Custom signatures 1000001 and 1000002 only; IDS action is distinct from UFW action.</p><div class="scroll"><table><thead><tr><th>Time (UTC)</th><th>Source</th><th>Destination</th><th>Signature</th><th>IDS action</th></tr></thead><tbody id="alerts"></tbody></table></div></section><div class="split"><section><h2>Firewall rule evidence</h2><pre id="rules"></pre><h2 style="margin-top:16px">Recent blocked packet logs</h2><pre id="blocks"></pre></section><section><h2>Prevention engine log</h2><pre id="prevent"></pre><h2 style="margin-top:16px">Server routing evidence</h2><pre id="route"></pre></section></div><section><h2>Certificate inventory &amp; validity</h2><p>Project policy checks using local public certificates and revocation database. Not proof of offline key storage or full external trust validation.</p><p id="pkierr"></p><div class="scroll"><table><thead><tr><th>Certificate</th><th>Role</th><th>Days left</th><th>Policy status</th><th>Reason</th></tr></thead><tbody id="certs"></tbody></table></div></section><section><h2>PKI audit log</h2><p id="auditerr"></p><div class="scroll"><table><thead><tr><th>Time (UTC)</th><th>Event</th><th>Reason</th><th>Branch</th></tr></thead><tbody id="audit"></tbody></table></div></section><section><h2>PDF report artifacts</h2><p>File presence only. Cryptographic verification and signing controls are not integrated in this version.</p><pre id="pdf"></pre></section><footer>Localhost-only dashboard. Synthetic data only. No root privileges or private-key reads. Refresh every 5 seconds.</footer></main><script>
const put=(id,t)=>document.getElementById(id).textContent=t??'—';function value(id,t,ok){put(id,t);document.getElementById(id).className='value '+(ok?'good':'warn')}function rows(id,values){let el=document.getElementById(id);el.replaceChildren();for(let r of values){let tr=document.createElement('tr');for(let c of r){let td=document.createElement('td');td.textContent=c??'—';tr.append(td)}el.append(tr)}}
async function refresh(){try{let r=await fetch('/api',{cache:'no-store'});if(!r.ok)throw Error('Dashboard API unavailable');let d=await r.json(),s=d.soc||{},fresh=s.fresh===true;put('fresh',fresh?'Live server snapshot: '+s.captured_utc+' • age '+s.age_seconds+' s':'STALE / OFFLINE: '+(s.error||'last snapshot '+s.captured_utc));value('fw',fresh&&s.firewall?.ok?(s.firewall.text.includes('Status: active')?'ACTIVE':'INACTIVE'):'UNKNOWN',fresh&&s.firewall?.text?.includes('Status: active'));value('ids',fresh&&s.ids?.text?s.ids.text.toUpperCase():'UNKNOWN',fresh&&s.ids?.text==='active');value('policy',fresh?(s.test_policy||'unknown').toUpperCase():'UNKNOWN',fresh&&s.test_policy==='blocked');value('alertsN',fresh&&s.alert_source_ok?s.alerts.length:'—',fresh&&s.alert_source_ok);value('blocksN',fresh&&s.block_source_ok?s.blocked_packets.length:'—',fresh&&s.block_source_ok);rows('alerts',(s.alerts||[]).slice().reverse().map(a=>[a.timestamp,a.src,a.dst+(a.port?':'+a.port:''),a.sid+' '+a.signature,a.action]));put('rules',s.firewall?.text||'Unavailable');put('blocks',(s.blocked_packets||[]).join('\n')||'No matching records in current log window');put('prevent',s.prevention?.text||s.prevention?.error||'Unavailable');put('route',[s.interfaces?.text,s.routes?.text].filter(Boolean).join('\n')||'Unavailable');rows('certs',(d.certificates||[]).map(c=>[c.certificate,c.usage,c.days==null?'—':c.days+(c.warning?' ⚠':''),c.status,c.reason]));put('pkierr',(d.pki_errors||[]).join('; '));rows('audit',(d.audit||[]).slice().reverse().map(a=>[a.timestamp_utc,a.event,a.reason,a.branch]));put('auditerr',d.audit_error||'');put('pdf',(d.pdf_artifacts||[]).map(p=>p.file+' — '+(p.present?'Present':'Not found')).join('\n'))}catch(e){put('fresh','Dashboard refresh failed: '+e.message);for(let id of ['fw','ids','policy','alertsN','blocksN'])value(id,'UNKNOWN',false)}finally{setTimeout(refresh,5000)}}refresh();
</script></body></html>'''
# Python interprets escapes in the HTML literal; preserve JS string escapes.
HTML=HTML.replace("join('\n')", "join('\\n')")

class Dashboard(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path=='/': body=HTML.encode(); typ='text/html; charset=utf-8'
        elif self.path in ('/api','/export'): body=json.dumps(read_state(),indent=2).encode(); typ='application/json'
        else: self.send_error(404); return
        self.send_response(200); self.send_header('Content-Type',typ); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('X-Frame-Options','DENY'); self.send_header('Content-Length',str(len(body)))
        if self.path=='/export': self.send_header('Content-Disposition','attachment; filename="dhrubotara-live-evidence.json"')
        self.end_headers(); self.wfile.write(body)
    def log_message(self,*args): pass

if __name__=='__main__':
    print('Dashboard: http://127.0.0.1:8090',flush=True)
    ThreadingHTTPServer(('127.0.0.1',8090),Dashboard).serve_forever()

"""Lab-only read-only feed. Root collector writes JSON; unprivileged HTTP serves it."""
import json, subprocess, time, sys, threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TEST_IP='192.168.56.20'
SERVER_IP='192.168.56.10'
PORT=8081
LAB=Path('/home/dhrubotara/dhrubotara-lab')

def command(*args):
    try:
        r=subprocess.run(args,capture_output=True,text=True,timeout=8)
        return {'ok':r.returncode==0,'text':r.stdout.strip(),'error':r.stderr.strip()[:300]}
    except (OSError,subprocess.TimeoutExpired) as e:
        return {'ok':False,'text':'','error':str(e)}

def tail(path,n):
    return command('/usr/bin/tail','-n',str(n),str(path))

def snapshot():
    ufw=command('/usr/sbin/ufw','status','numbered')
    suri=command('/usr/bin/systemctl','is-active','suricata')
    ip=command('/usr/sbin/ip','-br','addr')
    routes=command('/usr/sbin/ip','route')
    log=tail('/var/log/suricata/eve.json',5000)
    alerts=[]
    for line in log['text'].splitlines():
        try: e=json.loads(line)
        except ValueError: continue
        a=e.get('alert',{})
        if e.get('event_type')=='alert' and a.get('signature_id') in (1000001,1000002):
            alerts.append({'timestamp':e.get('timestamp'),'src':e.get('src_ip'),'dst':e.get('dest_ip'),'port':e.get('dest_port'),'signature':a.get('signature'),'sid':a.get('signature_id'),'action':a.get('action')})
    kernel=command('/usr/bin/journalctl','-k','--since','today','-n','3000','--no-pager','-o','short-iso')
    blocks=[l for l in kernel['text'].splitlines() if '[UFW BLOCK]' in l and 'SRC='+TEST_IP+' ' in l and 'DST='+SERVER_IP+' ' in l and 'DPT=8081 ' in l]
    prevention=tail(LAB/'prevention-final.log',40)
    state='unknown'
    if ufw['ok'] and 'Status: active' in ufw['text']:
        for line in ufw['text'].splitlines():
            if SERVER_IP+' 8081/tcp on enp0s8' in line and TEST_IP in line:
                if 'DENY IN' in line: state='blocked'; break
                if 'ALLOW IN' in line: state='allowed'; break
    return {'captured_utc':datetime.now(timezone.utc).isoformat(),'firewall':ufw,'ids':suri,'interfaces':ip,'routes':routes,'test_policy':state,'alerts':alerts[-40:],'alert_source_ok':log['ok'],'blocked_packets':blocks[-40:],'block_source_ok':kernel['ok'],'prevention':prevention}

class Feed(BaseHTTPRequestHandler):
    latest=None
    def do_GET(self):
        if self.path!='/snapshot': self.send_error(404); return
        body=self.latest
        if body is None: self.send_error(503,'No snapshot received'); return
        self.send_response(200); self.send_header('Content-Type','application/json'); self.send_header('Cache-Control','no-store'); self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self,*args): pass

def consume():
    for line in sys.stdin:
        try:
            obj=json.loads(line)
            if isinstance(obj,dict) and 'captured_utc' in obj: Feed.latest=json.dumps(obj).encode()
        except ValueError: pass
    Feed.latest=None

if __name__=='__main__':
    if sys.argv[1:]==['collect']:
        while True:
            print(json.dumps(snapshot()),flush=True)
            time.sleep(4)
    elif sys.argv[1:]==['serve']:
        threading.Thread(target=consume,daemon=True).start()
        print('Read-only SOC feed listening on 127.0.0.1:8765',flush=True)
        ThreadingHTTPServer(('127.0.0.1',8765),Feed).serve_forever()
    else: raise SystemExit('Use collect or serve')

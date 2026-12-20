"""Stage 3: public certificate inventory, chain checks, signed CRL health, local analytics.
Reuses Stage 2 PDF routes. No private-key reads, subprocesses, or privileged browser actions.
"""
import json
import math
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
from urllib.parse import urlsplit
import dhrubotara_soc_dashboard as stage1
import dhrubotara_soc_stage2 as stage2


def inventory():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import ExtendedKeyUsageOID, ObjectIdentifier
    from pki import authority as ca
    now = datetime.now(timezone.utc)
    errors = []
    rows = []
    crl_status = {'ok': False, 'reason': 'Not checked'}
    root = issuer = None
    try:
        root = ca._load_cert(ca.PKI / 'root-ca.pem')
        issuer = ca._load_cert(ca.ISSUING / 'issuing-ca.pem')
        root.verify_directly_issued_by(root)
        issuer.verify_directly_issued_by(root)
        for c in (root, issuer):
            if not c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise ValueError('CA basic constraints failed')
            if not c.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign:
                raise ValueError('CA key usage failed')
            if not c.not_valid_before_utc <= now <= c.not_valid_after_utc:
                raise ValueError('CA outside validity')
        chain_ok = True
    except Exception as e:
        chain_ok = False
        errors.append('CA chain check: '+str(e))
    revoked_serials = set()
    crl_serials = set()
    try:
        records = json.loads(ca.REVOCATION_FILE.read_text(encoding='utf-8'))
        if not isinstance(records, list): raise ValueError('Revocation database is not a list')
        revoked_serials = {int(r['serial'], 16) for r in records}
        crl = x509.load_pem_x509_crl(ca.CRL_FILE.read_bytes())
        crl_serials = {r.serial_number for r in crl}
        if issuer is None or crl.issuer != issuer.subject or not crl.is_signature_valid(issuer.public_key()):
            raise ValueError('CRL issuer/signature invalid')
        crl_status.update(last_update=crl.last_update_utc.isoformat(), next_update=crl.next_update_utc.isoformat() if crl.next_update_utc else None, entries=len(crl_serials), database_entries=len(revoked_serials))
        if not crl.next_update_utc or not crl.last_update_utc <= now <= crl.next_update_utc:
            raise ValueError('CRL stale or not yet valid')
        if crl_serials != revoked_serials:
            raise ValueError('CRL and local database serials differ')
        crl_status.update(ok=True, reason='Signature, freshness and serial sets verified')
    except Exception as e:
        crl_status['reason'] = str(e)
    files = [(ca.PKI / 'root-ca.pem', 'root'), (ca.ISSUING / 'issuing-ca.pem', 'issuing')]
    files.extend((p, None) for p in sorted(ca.LEAVES.glob('*.pem')) if not p.name.endswith(('-key.pem','-chain.pem')) and not p.is_symlink())
    for p, role in files:
        row = {'certificate': p.name, 'usage': role or 'unknown', 'status': 'Unavailable', 'category': 'unknown', 'reason': 'Not checked', 'chain_ok': False}
        try:
            # Only expected public PEM paths are read. Reject non-certificate PEM headers.
            with p.open('rb') as f:
                if f.readline().strip() != b'-----BEGIN CERTIFICATE-----':
                    raise ValueError('Not a public certificate PEM')
                c = x509.load_pem_x509_certificate(b'-----BEGIN CERTIFICATE-----\n' + f.read(65536))
            if role is None:
                eku = c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
                matches = [r for r,o in [('server',ExtendedKeyUsageOID.SERVER_AUTH),('client',ExtendedKeyUsageOID.CLIENT_AUTH),('document',ObjectIdentifier('1.3.6.1.5.5.7.3.36'))] if o in eku]
                role = matches[0] if len(matches)==1 else 'unknown'
            seconds = (c.not_valid_after_utc-now).total_seconds()
            row.update(usage=role, days=math.floor(seconds/86400), expiry=c.not_valid_after_utc.isoformat(), not_before=c.not_valid_before_utc.isoformat(), subject=c.subject.rfc4514_string(), issuer=c.issuer.rfc4514_string(), serial=format(c.serial_number,'x'), fingerprint=c.fingerprint(hashes.SHA256()).hex(), algorithm=c.signature_algorithm_oid.dotted_string, key_bits=getattr(c.public_key(),'key_size',None), warning=0<=seconds<=30*86400)
            try:
                parent = c if role=='root' else root if role=='issuing' else issuer
                if parent is None: raise ValueError('Issuer unavailable')
                c.verify_directly_issued_by(parent)
                row['chain_ok'] = chain_ok
            except Exception:
                row['chain_ok'] = False
            if role not in ('root','issuing') and (c.serial_number in revoked_serials or (crl_status['ok'] and c.serial_number in crl_serials)):
                cat,reason='revoked','certificate_revoked'
            elif now > c.not_valid_after_utc:
                cat,reason='expired','certificate_expired'
            elif now < c.not_valid_before_utc:
                cat,reason='unknown','certificate_not_yet_valid'
            elif not row['chain_ok']:
                cat,reason='unknown','CA or direct signature check failed'
            elif role in ('root','issuing'):
                cat,reason=('expiring' if row['warning'] else 'valid'),'CA signature, constraints and validity checked'
            elif role == 'unknown':
                cat,reason='unknown','Missing or ambiguous supported EKU'
            elif not crl_status['ok']:
                cat,reason='unknown','CRL health check failed: '+crl_status['reason']
            else:
                ok,reason=ca.validate_leaf(c,role)
                cat=('expiring' if row['warning'] else 'valid') if ok else ('revoked' if reason=='certificate_revoked' else 'unknown')
            row.update(category=cat,status={'valid':'Valid (local checks)','expiring':'Expiring soon','revoked':'Revoked','expired':'Expired','unknown':'Rejected / unknown'}[cat],reason=reason)
        except Exception as e:
            row['reason']=type(e).__name__+': '+str(e)[:180]
        rows.append(row)
    return rows,errors,crl_status


def pki_inventory():
    try:
        rows,errors,_ = inventory()
        return rows,errors
    except Exception as e:
        return [],['Inventory unavailable: '+str(e)]

# Keep Stage 1 state and Stage 2 verifier, replacing only the hard-coded inventory.
stage1.pki_inventory = pki_inventory

PANEL = r'''<section id="advanced"><h2>Advanced PKI &amp; SOC analytics</h2>
<p>Current public certificates and recent feed windows only. Counts are not lifetime totals or unique attacks. No external trust lookup.</p>
<div class="grid" id="pkicards"></div>
<div class="split"><div><h2>Certificate hierarchy</h2><div id="chain"></div><small>Direct signatures and local CA checks, not proof of offline private-key custody or full RFC 5280 validation.</small></div><div><h2>Recent security telemetry</h2><div id="securitybars"></div><h2 style="margin-top:20px">Certificate status distribution</h2><div id="certbars"></div></div></div>
<h2 style="margin-top:20px">Expiry and revocation alerts</h2><div id="warnings"></div>
<h2 style="margin-top:20px">Signed CRL health</h2><pre id="crlhealth">Loading...</pre>
<h2 style="margin-top:20px">Certificate details</h2><label for="certselect">Public certificate: </label><select id="certselect"></select><pre id="certdetail"></pre>
<h2 style="margin-top:20px">Administrative handoff</h2><p>Certificate revocation and lab firewall recovery require separate authorized terminal operations. The browser never receives private-key passphrases or root access. No changes are applied by this panel.</p>
<style>#advanced .treeitem{padding:9px 12px;border:1px solid #405568;border-radius:6px;margin:5px 0;overflow-wrap:anywhere}#advanced .leaf{margin-left:36px}#advanced .issuer{margin-left:18px}#advanced .bar{height:9px;background:#304454;border-radius:4px;margin:4px 0 10px;overflow:hidden}#advanced .bar i{display:block;background:#68a8cc;height:100%}#advanced .bad{color:#ff9999}#advanced select{max-width:100%;padding:8px;margin:8px 0;background:#243c50;color:#eef4fb;border:1px solid #557088}#advanced .notice{padding:6px 0;overflow-wrap:anywhere}</style></section>
<script>
let advancedRows=[];
function node(tag,txt,cls){let n=document.createElement(tag);n.textContent=txt;if(cls)n.className=cls;return n}
function showCert(){let sel=document.getElementById('certselect');let c=advancedRows.find(x=>x.certificate===sel.value);document.getElementById('certdetail').textContent=c?JSON.stringify(c,null,2):'No certificate details available'}
document.getElementById('certselect').addEventListener('change',showCert);
function barGroup(id,items){let el=document.getElementById(id);el.replaceChildren();let max=Math.max(1,...items.map(x=>x[1]??0));for(let [label,n] of items){el.append(node('div',label+': '+(n??'Unavailable')));let bar=node('div','','bar'),i=node('i','');i.style.width=(n==null?0:100*n/max)+'%';bar.append(i);el.append(bar)}}
function renderAdvanced(d){let cs=d.certificates||[],s=d.soc||{},fresh=s.fresh===true;advancedRows=cs;let cats=['valid','expiring','revoked','expired','unknown'];let counts=cats.map(k=>[k,cs.filter(c=>c.category===k).length]);let cards=document.getElementById('pkicards');cards.replaceChildren();for(let [k,v] of [['Monitored certificates',cs.length],['Expiring within 30 days',counts[1][1]],['Revoked',counts[2][1]],['Expired',counts[3][1]],['Rejected / unknown',counts[4][1]]]){let box=node('div','','card');box.append(node('small',k),node('div',v,'value'));cards.append(box)}
let tree=document.getElementById('chain');tree.replaceChildren();for(let c of [...cs.filter(c=>c.usage==='root'),...cs.filter(c=>c.usage==='issuing'),...cs.filter(c=>!['root','issuing'].includes(c.usage))]){let cls=c.usage==='root'?'':c.usage==='issuing'?' issuer':' leaf';let text=(c.usage==='root'?'Root CA: ':c.usage==='issuing'?'↳ Issuing CA: ':'↳ Leaf: ')+c.certificate+' · '+(c.chain_ok?'signature path checked':'path not verified')+' · '+c.status;tree.append(node('div',text,'treeitem'+cls+(c.category==='revoked'||!c.chain_ok?' bad':'')))}
let alerts=s.alerts||[];barGroup('securitybars',[['ICMP test alerts',fresh&&s.alert_source_ok?alerts.filter(a=>a.sid===1000001).length:null],['HTTP marker alerts',fresh&&s.alert_source_ok?alerts.filter(a=>a.sid===1000002).length:null],['Matching blocked packet records',fresh&&s.block_source_ok?(s.blocked_packets||[]).length:null]]);barGroup('certbars',counts);
let w=document.getElementById('warnings');w.replaceChildren();for(let c of cs.filter(c=>c.category!=='valid'))w.append(node('div',c.certificate+' — '+c.status+' — '+(c.days??'Unknown')+' days left','notice '+(c.category==='expiring'?'warn':'bad')));if(!w.children.length)w.append(node('div',cs.length?'No current certificate alerts':'Inventory unavailable'));
let sel=document.getElementById('certselect'),old=sel.value;sel.replaceChildren();for(let c of cs){let opt=node('option',c.certificate);opt.value=c.certificate;sel.append(opt)}if(cs.some(c=>c.certificate===old))sel.value=old;showCert();
}
async function crlRefresh(){try{let r=await fetch('/advanced/crl',{cache:'no-store'});if(!r.ok)throw Error('HTTP '+r.status);document.getElementById('crlhealth').textContent=JSON.stringify(await r.json(),null,2)}catch(e){document.getElementById('crlhealth').textContent='Unavailable: '+e.message}finally{setTimeout(crlRefresh,10000)}}crlRefresh();
</script>'''

HTML = stage2.HTML.replace('<section><h2>PKI audit log</h2>', PANEL+'<section><h2>PKI audit log</h2>',1).replace("put('pkierr',", "renderAdvanced(d);put('pkierr',",1)
assert 'renderAdvanced(d);put' in HTML and 'id="workbench"' in HTML and 'id="advanced"' in HTML

class Dashboard(stage2.Dashboard):
    def do_GET(self):
        if not self.host_ok(): return
        path=urlsplit(self.path).path
        if path=='/': return self.respond(HTML.encode('utf-8'),'text/html; charset=utf-8')
        if path=='/advanced/crl':
            try: return self.json_result(inventory()[2])
            except Exception as e: return self.json_result({'ok':False,'reason':str(e)})
        return super().do_GET()

if __name__=='__main__':
    print('Stage 3 dashboard: http://127.0.0.1:8090/',flush=True)
    ThreadingHTTPServer(('127.0.0.1',8090),Dashboard).serve_forever()

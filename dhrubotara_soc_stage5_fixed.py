"""Local academic certificate workbench. Keeps Stage 4 and earlier files unchanged."""
from __future__ import annotations

import base64
import getpass
import hashlib
import json
import re
import secrets
import socket
import threading
import warnings
from concurrent.futures import Future
from queue import Queue, Empty
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID
from pki import authority as ca
import dhrubotara_soc_stage4 as stage4

ORIGIN = stage4.ORIGIN
TOKEN = secrets.token_urlsafe(32)
LOCK = threading.Lock()
ADMIN_REQUEST = threading.Lock()
ADMIN_QUEUE = Queue(maxsize=1)
EVIDENCE = Path(ca.ROOT) / 'evidence/manual-demo/E-18-dashboard-input-tests/stage5-certificates'
NAME = re.compile(r'dashboard-demo-[a-z0-9][a-z0-9-]{0,39}\Z')
REASONS = ('key_compromise', 'superseded', 'cessation_of_operation', 'unspecified')
USAGES = ('client', 'server', 'document')
LIMIT = 65536

PANEL = r'''<section id="stage5cert"><h2>Stage 5 — Certificate Management Workbench</h2>
<p>Academic lab only. Grant/revoke are restricted to new dashboard-demo-* client certificates. Every change requires confirmation and Issuing CA passphrase in the local terminal. Dual approval and callback inputs are simulated, not authenticated human approvals.</p>
<label><input id="c5consent" type="checkbox"> I confirm this is an authorized synthetic lab test.</label>
<h3>1. Grant demo certificate</h3>
<label>Name <input id="c5name" value="dashboard-demo-01" maxlength="55"></label>
<label>Validity days <input id="c5days" type="number" min="1" max="90" value="30"></label><br>
<label>Demo approver 1 <input id="c5a1" value="demo-operator-a" maxlength="64"></label>
<label>Demo approver 2 <input id="c5a2" value="demo-operator-b" maxlength="64"></label>
<label><input id="c5callback" type="checkbox"> Simulated known-number callback verified</label>
<p><button id="c5grant" type="button">Grant Certificate</button> <button id="c5download" type="button" disabled>Download public certificate</button></p>
<h3>2. Verify a public certificate</h3>
<p>Choose a PEM certificate file, or leave the chooser empty to verify the latest certificate granted in this page. Never upload private keys.</p>
<input id="c5file" type="file" accept=".pem,.crt,.cer">
<label>Expected usage <select id="c5usage"><option value="client">Client</option><option value="server">Server</option><option value="document">Document signer</option></select></label>
<button id="c5verify" type="button">Verify Certificate / Check Lifetime</button>
<h3>3. Revoke demo certificate</h3>
<label>Name <input id="c5revokeName" value="dashboard-demo-01" maxlength="55"></label>
<label>Reason <select id="c5reason"><option>superseded</option><option>key_compromise</option><option>cessation_of_operation</option><option>unspecified</option></select></label>
<button id="c5revoke" type="button">Revoke Certificate</button>
<p>After revocation, verify the same public certificate again. The signed CRL and verification result are stored as evidence.</p>
<h3>4. Certificate operation result</h3><pre id="c5result" aria-live="polite">Ready.</pre>
<style>#stage5cert input:not([type=checkbox]),#stage5cert select{max-width:100%;padding:7px;margin:5px;background:#243c50;color:#eef4fb;border:1px solid #557088;border-radius:4px}#stage5cert button{padding:9px 12px;margin:4px;background:#243c50;color:#eef4fb;border:1px solid #557088;border-radius:6px;cursor:pointer}#stage5cert button:disabled{opacity:.5;cursor:default}#c5result{white-space:pre-wrap;overflow-wrap:anywhere}</style>
<script>
(()=>{
const el=id=>document.getElementById(id), token='__CERT_TOKEN__';
let pem=null, name=null, busy=false;
function state(){for(const id of ['c5grant','c5verify','c5revoke'])el(id).disabled=busy;el('c5download').disabled=busy||!pem;}
async function request(action,data){
 const r=await fetch('/stage5/cert/'+action,{method:'POST',headers:{'Content-Type':'application/json','X-Stage5-Token':token},body:JSON.stringify(data),cache:'no-store'});
 if(!r.ok)throw Error('HTTP '+r.status);const j=await r.json();const p=j.public_certificate_pem;delete j.public_certificate_pem;el('c5result').textContent=JSON.stringify(j,null,2);return {j,p};
}
function run(fn){return async()=>{if(busy)return;busy=true;state();try{if(!el('c5consent').checked)throw Error('Confirm the authorized lab test first.');el('c5result').textContent='Working... Grant/revoke require confirmation in the Dashboard PowerShell terminal.';await fn();}catch(e){el('c5result').textContent='ERROR: '+e.message;}finally{busy=false;state();}};}
el('c5grant').onclick=run(async()=>{const n=el('c5name').value.trim();const {j,p}=await request('grant',{name:n,days:Number(el('c5days').value),approvals:[el('c5a1').value.trim(),el('c5a2').value.trim()],callback:el('c5callback').checked});if(j.ok&&p){pem=p;name=n;el('c5revokeName').value=n;el('c5file').value='';}});
el('c5download').onclick=()=>{if(!pem)return;const u=URL.createObjectURL(new Blob([pem],{type:'application/x-pem-file'}));const a=document.createElement('a');a.href=u;a.download=name+'.pem';a.click();setTimeout(()=>URL.revokeObjectURL(u),1000);};
el('c5verify').onclick=run(async()=>{const f=el('c5file').files[0];if(f&&f.size>32000)throw Error('Public certificate exceeds size limit.');const p=f?await f.text():pem;if(!p)throw Error('Choose a public PEM certificate or grant one first.');await request('verify',{pem:p,usage:el('c5usage').value});});
el('c5revoke').onclick=run(async()=>{const n=el('c5revokeName').value.trim();if(!confirm('Revoke demo certificate '+n+'? Revocation is irreversible.')){el('c5result').textContent='Cancelled.';return;}await request('revoke',{name:n,reason:el('c5reason').value});});state();
})();
</script></section>'''.replace('__CERT_TOKEN__', TOKEN)
ANCHOR = '<section id="advanced">'
if ANCHOR not in stage4.HTML:
    raise RuntimeError('Advanced panel anchor not found; original files unchanged.')
HTML = stage4.HTML.replace(ANCHOR, PANEL + ANCHOR, 1)


def utc():
    return datetime.now(timezone.utc)


def record(action, result, cert=None, crl=None):
    folder = EVIDENCE / (utc().strftime('%Y%m%dT%H%M%SZ') + '-' + action + '-' + uuid4().hex[:10])
    folder.mkdir(parents=True, exist_ok=False)
    result.update(operation=action, recorded_utc=utc().isoformat(), evidence_folder=str(folder.relative_to(ca.ROOT)))
    if cert is not None:
        data = cert.public_bytes(serialization.Encoding.PEM)
        (folder / 'public-certificate.pem').write_bytes(data)
        result['certificate_pem_sha256'] = hashlib.sha256(data).hexdigest()
    if crl is not None:
        (folder / 'published-crl.pem').write_bytes(crl.public_bytes(serialization.Encoding.PEM))
    (folder / 'result.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    return result


def demo_name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ValueError('Use dashboard-demo- followed by lowercase letters, digits or hyphens.')
    return value


def details(cert, usage):
    valid, reason = ca.validate_leaf(cert, usage)
    now = utc()
    start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
    days = (end - now).days
    return dict(accepted=bool(valid), reason=str(reason), usage=usage,
                serial_hex=format(cert.serial_number, 'x'), subject=cert.subject.rfc4514_string(),
                issuer=cert.issuer.rfc4514_string(), not_before=start.isoformat(), not_after=end.isoformat(),
                days_remaining=days, expired=now > end, not_yet_valid=now < start,
                expiry_warning=start <= now <= end and days <= 30,
                revoked=bool(ca.certificate_is_revoked(cert)))


def read_public_pem(value):
    if not isinstance(value, str) or len(value) > 32000:
        raise ValueError('Expected one public PEM certificate.')
    try:
        raw = value.strip().encode('ascii')
    except UnicodeError:
        raise ValueError('Expected ASCII public PEM certificate.') from None
    if not re.fullmatch(rb'-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+\s+-----END CERTIFICATE-----', raw):
        raise ValueError('Only one public certificate PEM is permitted; no private keys or chains.')
    try:
        return x509.load_pem_x509_certificate(raw)
    except ValueError:
        raise ValueError('Invalid public certificate PEM.') from None


def console_secret(prompt):
    if threading.current_thread() is not threading.main_thread():
        raise RuntimeError('Secret prompts must run on the main console thread.')
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        return getpass.getpass(prompt)


def run_admin_on_console(handler, body):
    # HTTP handlers submit a request, but all authorization and CA changes
    # are executed serially by the main console thread.
    if not ADMIN_REQUEST.acquire(blocking=False):
        raise ValueError('Another certificate change is pending; finish it in the terminal first.')
    try:
        future = Future()
        ADMIN_QUEUE.put_nowait((handler, body, future))
        return future.result()
    finally:
        ADMIN_REQUEST.release()


def process_admin_request(timeout=0.25):
    if threading.current_thread() is not threading.main_thread():
        raise RuntimeError('Admin request processing requires the main thread.')
    try:
        handler, body, future = ADMIN_QUEUE.get(timeout=timeout)
    except Empty:
        return
    try:
        future.set_result(handler(body))
    except Exception as exc:
        future.set_exception(exc)
    except KeyboardInterrupt:
        future.set_exception(ValueError('Terminal session interrupted; check certificate state before retrying.'))
        raise
    finally:
        ADMIN_QUEUE.task_done()


def terminal_authorize(action, name, context):
    print('\nStage 5 LOCAL AUTHORIZATION:', action, name, context, flush=True)
    expected = action.upper() + ' ' + name
    if input('Type ' + expected + ' to authorize (anything else cancels): ').strip() != expected:
        raise ValueError('Operation cancelled in terminal.')
    pw = console_secret('Issuing CA private-key passphrase: ')
    try:
        cert = ca._load_cert(ca.ISSUING / 'issuing-ca.pem')
        key = ca._load_key(ca.ISSUING / 'private' / 'issuing-key.pem', pw)
        if key.public_key().public_numbers() != cert.public_key().public_numbers():
            raise ValueError('Issuing key does not match certificate.')
    except Exception as exc:
        print('Issuing CA diagnostic:', type(exc).__name__, flush=True)
        raise ValueError('Issuing CA key could not be unlocked or matched; no change requested.') from None
    return pw, cert, key


def grant(body):
    name = demo_name(body.get('name'))
    days = body.get('days')
    if type(days) is not int or not 1 <= days <= 90:
        raise ValueError('Validity must be a whole number between 1 and 90 days.')
    approvals = body.get('approvals')
    if not isinstance(approvals, list) or len(approvals) != 2 or not all(isinstance(x, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,64}', x) for x in approvals):
        raise ValueError('Enter two simulated approver identifiers.')
    if approvals[0].casefold() == approvals[1].casefold():
        return record('grant', dict(ok=False, name=name, reason='dual_approval_required', simulated_approval=True))
    approved, reason = ca.issuance_approved(approvals, body.get('callback') is True)
    if not approved:
        return record('grant', dict(ok=False, name=name, reason=str(reason), simulated_approval=True))
    paths = [ca.LEAVES / (name+s) for s in ('.pem','-key.pem','-chain.pem')]
    with LOCK, stage4.LOCK:
        if any(p.exists() for p in paths):
            raise ValueError('Demo name already exists. Choose a new name; nothing overwritten.')
        pw, issuer, key = terminal_authorize('grant', name, f'validity={days} days; simulated approval gate passed')
        try:
            leaf_pw = console_secret('New demo leaf private-key passphrase (12+ characters): ')
            confirm = console_secret('Confirm demo leaf passphrase: ')
            if len(leaf_pw) < 12 or leaf_pw != confirm:
                raise ValueError('Demo leaf passphrase too short or confirmation mismatch.')
            if leaf_pw == pw:
                raise ValueError('Demo leaf passphrase must differ from Issuing CA passphrase.')
            cert = ca._issue_leaf(name=name, cn=name+'.dhrubotara.test', ou='Dashboard Demo',
                                  leaf_password=leaf_pw, eku=[ExtendedKeyUsageOID.CLIENT_AUTH], sans=[],
                                  key_size=2048, validity_days=days, issuing_password=pw,
                                  issuing_cert=issuer, issuing_key=key)
        finally:
            del pw, key
            # No passphrase is written to any result or log by this workbench.
            if 'leaf_pw' in locals(): del leaf_pw
            if 'confirm' in locals(): del confirm
        status = details(cert, 'client')
        result = record('grant', dict(ok=status['accepted'] and not status['revoked'], name=name,
                        simulated_approval=True, terminal_authorized=True, requested_validity_days=days,
                        approval_note='Demo policy inputs, not independent human approvals; existing issuance-log approved_by is not independent proof.',
                        verification=status), cert)
        result['public_certificate_pem'] = cert.public_bytes(serialization.Encoding.PEM).decode('ascii')
        return result


def revoke(body):
    name = demo_name(body.get('name'))
    reason = body.get('reason')
    if reason not in REASONS:
        raise ValueError('Unsupported revocation reason.')
    with LOCK, stage4.LOCK:
        path = ca.LEAVES / (name+'.pem')
        if not path.is_file():
            raise ValueError('Demo certificate not found.')
        cert = ca._load_cert(path)
        from cryptography.x509.oid import NameOID
        if (cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value != name+'.dhrubotara.test' or
                cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)[0].value != 'Dashboard Demo'):
            raise ValueError('Only certificates issued by this dashboard demo workbench may be revoked.')
        if ca.certificate_is_revoked(cert):
            raise ValueError('Certificate is already revoked.')
        pw, issuer, key = terminal_authorize('revoke', name, 'reason='+reason)
        try:
            serial = ca.revoke_certificate(name, reason, pw)
        finally:
            del pw, key
        crl = x509.load_pem_x509_crl(ca.CRL_FILE.read_bytes())
        entry = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
        crl_reason = None
        if entry is not None:
            try:
                crl_reason = entry.extensions.get_extension_for_class(x509.CRLReason).value.reason.name
            except x509.ExtensionNotFound:
                pass
        now = utc()
        crl_status = dict(signature_valid=crl.is_signature_valid(issuer.public_key()), issuer_matches=crl.issuer==issuer.subject,
                          serial_present=entry is not None, reason=crl_reason,
                          fresh=crl.next_update_utc is not None and crl.last_update_utc <= now <= crl.next_update_utc)
        status = details(cert, 'client')
        passed = (not status['accepted'] and status['reason']=='certificate_revoked' and status['revoked'] and
                  crl_status['signature_valid'] and crl_status['issuer_matches'] and crl_status['serial_present'] and crl_status['fresh'] and crl_reason==reason)
        return record('revoke', dict(ok=passed, name=name, terminal_authorized=True, revocation_reason=reason,
                      returned_serial=str(serial), verification=status, crl=crl_status), cert, crl)


def verify(body):
    usage = body.get('usage')
    if usage not in USAGES:
        raise ValueError('Select a supported certificate usage.')
    cert = read_public_pem(body.get('pem'))
    with LOCK:
        return record('verify', dict(ok=True, verification=details(cert, usage)), cert)


class Dashboard(stage4.Dashboard):
    def do_GET(self):
        if urlsplit(self.path).path == '/':
            if not self.host_ok(): return
            return self.respond(HTML.encode('utf-8'), 'text/html; charset=utf-8')
        return super().do_GET()

    def do_POST(self):
        path = urlsplit(self.path).path
        if not path.startswith('/stage5/cert/'):
            return super().do_POST()
        if not self.host_ok(): return
        if (self.headers.get('Host') != '127.0.0.1:8090' or self.headers.get('Origin') != ORIGIN or
                not secrets.compare_digest(self.headers.get('X-Stage5-Token', ''), TOKEN)):
            return self.send_error(403)
        action = path.rsplit('/', 1)[-1]
        handlers = {'grant': grant, 'revoke': revoke, 'verify': verify}
        if action not in handlers: return self.send_error(404)
        try:
            n = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            n = 0
        if not 0 < n <= LIMIT or self.headers.get('Content-Type') != 'application/json':
            return self.send_error(400, 'Expected bounded JSON')
        self.connection.settimeout(15)
        try:
            raw = self.rfile.read(n)
            if len(raw) != n: raise ValueError('Incomplete request.')
            body = json.loads(raw)
            if not isinstance(body, dict): raise ValueError('Expected JSON object.')
            self.connection.settimeout(None)  # Local terminal confirmation may take longer.
            result = run_admin_on_console(handlers[action], body) if action in ('grant', 'revoke') else handlers[action](body)
            return self.json_result(result)
        except (ValueError, EOFError) as exc:
            # Validation messages are controlled; do not echo submitted bytes or passphrases.
            message = str(exc) if type(exc) is ValueError else 'Invalid request or terminal input ended.'
            return self.json_result({'ok': False, 'error': message})
        except Exception as exc:
            print('Stage 5 operation failed:', type(exc).__name__, flush=True)
            return self.json_result({'ok': False, 'error': 'Operation failed: '+type(exc).__name__+'; check current certificate/CRL state before retrying.'})


class LocalServer(ThreadingHTTPServer):
    allow_reuse_address = False
    allow_reuse_port = False
    def server_bind(self):
        if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def main():
    stage4.signing_policy()
    # Bind before asking for secrets: fail if Stage 3 or 4 still owns port 8090.
    with LocalServer(('127.0.0.1', 8090), Dashboard) as server:
        password = console_secret('Document-signing private-key passphrase: ')
        try:
            stage4.SIGNER = stage4.signers.SimpleSigner.load(
                key_file=str(ca.LEAVES / 'document-signer-key.pem'),
                cert_file=str(ca.LEAVES / 'document-signer.pem'),
                ca_chain_files=[str(ca.ISSUING / 'issuing-ca.pem')],
                key_passphrase=password.encode('utf-8'))
        finally:
            del password
        if stage4.SIGNER is None:
            raise SystemExit('Could not unlock document signing key. No server started.')
        print('Stage 5 dashboard: '+ORIGIN+'/', flush=True)
        print('Stage 5 fixed: CA authorization runs on the main console thread.', flush=True)
        print('PDF signing retained; certificate changes require separate terminal authorization.', flush=True)
        http_thread = threading.Thread(target=server.serve_forever, name='stage5-http', daemon=True)
        http_thread.start()
        try:
            while http_thread.is_alive():
                process_admin_request()
        except KeyboardInterrupt:
            pass
        finally:
            server.shutdown()
            http_thread.join()
            stage4.SIGNER = None


if __name__ == '__main__':
    main()

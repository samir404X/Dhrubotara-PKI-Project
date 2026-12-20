"""Local-only academic signing workbench. Extends the existing Stage-3 dashboard."""
from __future__ import annotations

import base64
import getpass
import hashlib
import io
import json
import re
import secrets
import threading
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import signers
from pyhanko.sign.fields import SigFieldSpec
from pki.authority import ROOT, LEAVES, ISSUING, _load_cert, validate_leaf
import dhrubotara_soc_stage2 as stage2
import dhrubotara_soc_stage3 as stage3

ORIGIN = 'http://127.0.0.1:8090'
LIMIT = 8 * 1024 * 1024
TOKEN = secrets.token_urlsafe(32)
LOCK = threading.Lock()
SIGNER = None
EVIDENCE = Path(ROOT) / 'evidence/manual-demo/E-18-dashboard-input-tests/stage4-pdf'

PANEL = r'''<section id="stage4pdf"><h2>Stage 4 — PDF Signing &amp; Tampering Workbench</h2>
<p>Authorized synthetic academic PDFs only (max 8 MiB). Never upload real patient reports. Signing key is unlocked in the local terminal, not in the browser. Generated files and verification results are saved as lab evidence.</p>
<label><input id="s4consent" type="checkbox"> I confirm these are synthetic lab documents.</label>
<h3>1. Sign a new unsigned PDF</h3>
<input type="file" id="s4unsigned" accept="application/pdf,.pdf"> <button type="button" id="s4sign">Digitally sign PDF</button>
<p><button type="button" id="s4downloadSigned">Download signed PDF</button> <button type="button" id="s4verifySigned">Verify signed PDF</button></p>
<h3>2. Create a tampered copy (never changes the original)</h3>
<p>Optional: select a different locally valid synthetic signed PDF. Otherwise uses the signed PDF from step 1.</p>
<input type="file" id="s4signedInput" accept="application/pdf,.pdf">
<p><label>Original text <input id="s4needle" value="Demonstration data only" maxlength="120"></label> <label>Replacement text <input id="s4replacement" value="Altered result data!!!!" maxlength="120"></label></p>
<p>Use equal-length ASCII text appearing exactly once in the uncompressed signed PDF. For compressed text, use the existing Stage-3 verifier or a synthetic uncompressed sample; this operation does not rewrite compressed PDF streams.</p>
<button type="button" id="s4tamper">Create tampered copy</button> <button type="button" id="s4downloadTampered">Download tampered PDF</button> <button type="button" id="s4verifyTampered">Verify tampered PDF</button>
<h3>3. Operation result</h3><pre id="s4result" aria-live="polite">Ready.</pre>
<style>#stage4pdf input:not([type=checkbox]){max-width:100%;padding:7px;margin:5px 0;background:#243c50;color:#eef4fb;border:1px solid #557088;border-radius:4px}#stage4pdf button{padding:9px 12px;margin:4px;background:#243c50;color:#eef4fb;border:1px solid #557088;border-radius:6px;cursor:pointer}#stage4pdf button:disabled{opacity:.5;cursor:default}#s4result{white-space:pre-wrap;overflow-wrap:anywhere}</style>
<script>
(()=>{
const el=id=>document.getElementById(id), token='__STAGE4_TOKEN__';
let signed=null,tampered=null,busy=false;
const result=el('s4result');
const decode=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
function refresh(){for(const [id,ready] of [['s4sign',true],['s4tamper',true],['s4downloadSigned',!!signed],['s4verifySigned',!!signed],['s4downloadTampered',!!tampered],['s4verifyTampered',!!tampered]])el(id).disabled=busy||!ready;}
async function file(id){const f=el(id).files[0];if(!f)throw Error('Choose a PDF first.');if(f.size>8388608)throw Error('PDF exceeds 8 MiB.');return f;}
async function request(action,data,query=''){
 const r=await fetch('/stage4/pdf/'+action+query,{method:'POST',headers:{'Content-Type':'application/pdf','X-Stage4-Token':token},body:data,cache:'no-store'});
 if(!r.ok)throw Error('HTTP '+r.status);
 const j=await r.json(); const payload=j.pdf_base64; delete j.pdf_base64;
 result.textContent=JSON.stringify(j,null,2);
 if(!j.ok) return null;
 return payload?decode(payload):null;
}
function run(fn){return async()=>{if(busy)return;busy=true;refresh();try{if(!el('s4consent').checked)throw Error('Confirm synthetic lab documents first.');result.textContent='Working...';await fn();}catch(e){result.textContent='ERROR: '+e.message;}finally{busy=false;refresh();}};}
function download(data,name){if(!data)return;const url=URL.createObjectURL(new Blob([data],{type:'application/pdf'}));const a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
el('s4sign').onclick=run(async()=>{signed=null;tampered=null;signed=await request('sign',await file('s4unsigned'));});
el('s4tamper').onclick=run(async()=>{tampered=null;const data=el('s4signedInput').files.length?await file('s4signedInput'):signed;if(!data)throw Error('Sign or select a valid signed PDF first.');const q=new URLSearchParams({original:el('s4needle').value,replacement:el('s4replacement').value});tampered=await request('tamper',data,'?'+q.toString());});
el('s4verifySigned').onclick=run(async()=>{await request('verify',signed);});
el('s4verifyTampered').onclick=run(async()=>{await request('verify',tampered);});
el('s4downloadSigned').onclick=()=>download(signed,'stage4-signed-report.pdf');
el('s4downloadTampered').onclick=()=>download(tampered,'stage4-tampered-report.pdf');
refresh();
})();
</script></section>'''.replace('__STAGE4_TOKEN__', TOKEN)

ANCHOR = '<section id="advanced">'
if ANCHOR not in stage3.HTML:
    raise RuntimeError('Stage-3 advanced panel anchor not found; original files unchanged.')
HTML = stage3.HTML.replace(ANCHOR, PANEL + ANCHOR, 1)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verify(data):
    result = stage2.verify_pdf(data)
    if not isinstance(result, dict) or not isinstance(result.get('accepted'), bool):
        raise RuntimeError('Unexpected Stage-2 verifier response')
    return result


def signing_policy():
    cert = _load_cert(LEAVES / 'document-signer.pem')
    valid, reason = validate_leaf(cert, 'document')
    if not valid:
        raise ValueError('Report signer rejected by local policy: ' + str(reason))


def sign_pdf(data):
    with LOCK:
        signing_policy()
        if SIGNER is None:
            raise ValueError('Signing session is not unlocked.')
        source = io.BytesIO(data)
        reader = PdfFileReader(source)
        if reader.embedded_signatures:
            raise ValueError('Upload an unsigned PDF, not an already signed report.')
        source.seek(0)
        writer = IncrementalPdfFileWriter(source)
        pdf_signer = signers.PdfSigner(
            signers.PdfSignatureMetadata(field_name='DhrubotaraSignature'),
            signer=SIGNER,
            new_field_spec=SigFieldSpec(sig_field_name='DhrubotaraSignature'),
        )
        result = pdf_signer.sign_pdf(writer)
        return result if isinstance(result, bytes) else result.getvalue()


def tamper_pdf(data, original, replacement):
    if not verify(data)['accepted']:
        raise ValueError('The source signed PDF must first pass current lab policy.')
    for s in (original, replacement):
        if not re.fullmatch(r'[A-Za-z0-9 .!_\-]{1,120}', s):
            raise ValueError('Use 1–120 plain ASCII letters, digits, spaces or .!_- only.')
    a, b = original.encode('ascii'), replacement.encode('ascii')
    if a == b or len(a) != len(b):
        raise ValueError('Replacement must be different and have exactly the same byte length.')
    if data.count(a) != 1:
        raise ValueError('Original text must appear exactly once as uncompressed PDF bytes. Use the synthetic sample.')
    return data.replace(a, b, 1)


def record(action, data, outcome, output=None):
    folder = EVIDENCE / (datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + action + '-' + uuid4().hex[:10])
    folder.mkdir(parents=True, exist_ok=False)
    outcome.update({'operation': action, 'input_sha256': sha(data), 'recorded_utc': datetime.now(timezone.utc).isoformat(), 'evidence_folder': str(folder.relative_to(ROOT))})
    if output is not None:
        name = 'signed-report.pdf' if action == 'sign' else 'tampered-report.pdf'
        (folder / name).write_bytes(output)
        outcome['output_sha256'] = sha(output)
        outcome['output_file'] = name
    (folder / 'result.json').write_text(json.dumps(outcome, indent=2), encoding='utf-8')
    return outcome


class Dashboard(stage3.Dashboard):
    def do_GET(self):
        if urlsplit(self.path).path == '/':
            if not self.host_ok():
                return
            return self.respond(HTML.encode('utf-8'), 'text/html; charset=utf-8')
        return super().do_GET()

    def do_POST(self):
        parsed = urlsplit(self.path)
        if not parsed.path.startswith('/stage4/pdf/'):
            return super().do_POST()
        if not self.host_ok():
            return
        if (self.headers.get('Host') != '127.0.0.1:8090' or
                self.headers.get('Origin') != ORIGIN or
                not secrets.compare_digest(self.headers.get('X-Stage4-Token', ''), TOKEN)):
            self.send_error(403)
            return
        action = parsed.path.rsplit('/', 1)[-1]
        if action not in ('sign', 'tamper', 'verify'):
            self.send_error(404)
            return
        try:
            n = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            n = 0
        if not 0 < n <= LIMIT or self.headers.get('Content-Type') != 'application/pdf':
            self.send_error(400, 'Expected PDF bytes, max 8 MiB')
            return
        self.connection.settimeout(15)
        data = self.rfile.read(n)
        if len(data) != n or not data.startswith(b'%PDF-'):
            return self.json_result({'ok': False, 'error': 'Invalid or incomplete PDF input.'})
        try:
            output = None
            if action == 'verify':
                verification = verify(data)
                result = {'ok': True, 'verification': verification}
            elif action == 'sign':
                output = sign_pdf(data)
                verification = verify(output)
                if not verification['accepted']:
                    return self.json_result(record(action, data, {'ok': False, 'error': 'Signed output did not pass current policy.', 'verification': verification}))
                result = {'ok': True, 'verification': verification}
            else:
                q = parse_qs(parsed.query, keep_blank_values=True)
                original = q.get('original', [''])[0]
                replacement = q.get('replacement', [''])[0]
                output = tamper_pdf(data, original, replacement)
                verification = verify(output)
                result = {'ok': not verification['accepted'], 'verification': verification, 'original_text': original, 'replacement_text': replacement}
                if verification['accepted']:
                    result['error'] = 'Unexpected acceptance; tampered output not released.'
                    output = None
            result = record(action, data, result, output)
            if output is not None:
                result['pdf_base64'] = base64.b64encode(output).decode('ascii')
            return self.json_result(result)
        except ValueError as e:
            # Do not log passphrases or document bytes.
            return self.json_result({'ok': False, 'error': str(e)})
        except Exception as e:
            print('Stage-4 operation failed:', type(e).__name__, flush=True)
            return self.json_result({'ok': False, 'error': 'Operation failed: ' + type(e).__name__})


def main():
    global SIGNER
    signing_policy()
    print('Stage 4: synthetic academic PDFs only. Unlock signing for this local session.', flush=True)
    password = getpass.getpass('Document-signing private-key passphrase: ')
    try:
        SIGNER = signers.SimpleSigner.load(
            key_file=str(LEAVES / 'document-signer-key.pem'),
            cert_file=str(LEAVES / 'document-signer.pem'),
            ca_chain_files=[str(ISSUING / 'issuing-ca.pem')],
            key_passphrase=password.encode('utf-8'),
        )
    finally:
        del password
    if SIGNER is None:
        raise SystemExit('Could not unlock document signing key. No server started.')
    print('Stage 4 dashboard: ' + ORIGIN + '/', flush=True)
    print('Signing enabled for this local session; Ctrl+C stops it.', flush=True)
    try:
        with ThreadingHTTPServer(('127.0.0.1', 8090), Dashboard) as server:
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        SIGNER = None


if __name__ == '__main__':
    main()

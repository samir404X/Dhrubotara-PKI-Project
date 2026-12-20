"""Localhost academic dashboard: live monitoring + single-signature PDF verification.
No private key reads; uploaded PDF bytes are processed in memory, never written to disk.
"""
import asyncio
import hashlib
import io
import json
from datetime import datetime, timezone
from urllib.parse import urlsplit
from http.server import ThreadingHTTPServer
import dhrubotara_soc_dashboard as stage1

MAX_PDF = 8 * 1024 * 1024
HOST = '127.0.0.1:8090'
SAMPLES = {'unsigned':'sample-report.pdf', 'signed':'sample-report.signed.pdf', 'tampered':'sample-report.tampered.pdf'}


def verify_pdf(data):
    result = {'checked_utc': datetime.now(timezone.utc).isoformat(),
              'sha256': hashlib.sha256(data).hexdigest(), 'accepted': False, 'reason': '', 'checks': {}}
    def finish(reason, accepted=False):
        result.update(reason=reason, accepted=accepted)
        return result
    if not data.startswith(b'%PDF-'):
        return finish('not_a_pdf')
    try:
        from cryptography import x509
        from pyhanko.keys import load_cert_from_pemder
        from pyhanko.pdf_utils.reader import PdfFileReader
        from pyhanko.sign.validation import async_validate_pdf_signature
        from pyhanko_certvalidator import ValidationContext
        from pki.authority import PKI, ISSUING, validate_leaf
    except ImportError as exc:
        return finish('verification_dependency_unavailable: ' + str(exc))
    try:
        reader = PdfFileReader(io.BytesIO(data))
        signatures = reader.embedded_signatures
        if not signatures:
            return finish('no_embedded_signature')
        if len(signatures) != 1:
            return finish('single_document_signature_required_by_lab_policy')
        sig = signatures[0]
        if str(sig.sig_object_type) != '/Sig':
            return finish('document_signature_required')
        # Use the certificate embedded in this PDF, not the currently installed signer.
        cert = x509.load_der_x509_certificate(sig.signer_cert.dump())
        result['signer'] = cert.subject.rfc4514_string()
        result['serial'] = format(cert.serial_number, 'x')
        ok, reason = validate_leaf(cert, 'document')
        result['checks']['signer_policy'] = reason
        if not ok:
            return finish(reason)
        root = load_cert_from_pemder(str(PKI / 'root-ca.pem'))
        issuer = load_cert_from_pemder(str(ISSUING / 'issuing-ca.pem'))
        context = ValidationContext(trust_roots=[root], other_certs=[issuer], allow_fetching=False)
        status = asyncio.run(async_validate_pdf_signature(sig, context))
        coverage = getattr(status.coverage, 'name', str(status.coverage))
        result['checks'].update(integrity=bool(status.intact), cms_signature=bool(status.valid),
                                pyhanko_bottom_line=bool(status.bottom_line), coverage=coverage)
        if not status.intact:
            return finish('document_integrity_failed')
        if not status.valid or not status.bottom_line:
            return finish('signature_or_trust_validation_failed')
        if coverage != 'ENTIRE_FILE':
            return finish('full_file_coverage_required')
        # Recheck current revocation state after cryptographic work.
        ok, reason = validate_leaf(cert, 'document')
        result['checks']['signer_policy'] = reason
        if not ok:
            return finish(reason)
        return finish('valid_under_current_lab_policy', True)
    except Exception as exc:
        return finish('verification_error: ' + type(exc).__name__)

WORKBENCH = '''<section id="workbench"><h2>PDF signature workbench</h2>
<p>One document signature, full-file coverage and current local revocation policy. Synthetic PDFs only. No upload retention or external trust lookup.</p>
<div style="display:flex;gap:10px;flex-wrap:wrap;margin:15px 0">
<button type="button" data-sample="unsigned">Verify unsigned sample</button>
<button type="button" data-sample="signed">Verify genuine sample</button>
<button type="button" data-sample="tampered">Verify tampered sample</button>
<a href="/pdf/download/signed">Download signed sample</a></div>
<label for="pdfFile">Choose a synthetic PDF (max 8 MiB)</label><br>
<input type="file" id="pdfFile" accept="application/pdf,.pdf"> <button type="button" id="verifyUpload">Verify selected PDF</button>
<h3 id="pdfVerdict" aria-live="polite">No verification performed yet</h3><pre id="pdfResult">Select a test above.</pre>
<p>Signing remains a separate approved terminal operation. Run <code>.\\run_pdf_demo.ps1</code> from the existing project using a separate PowerShell. The signing passphrase is never entered in this dashboard.</p>
<style>#workbench button{background:#243c50;color:#eef4fb;border:1px solid #557088;border-radius:6px;padding:9px 12px;cursor:pointer}#workbench button:disabled{opacity:.5;cursor:wait}#workbench h3{margin:16px 0 7px}#workbench .fail{color:#ff9999}#workbench input{margin:10px 0}</style>
</section><script>
(function(){const root=document.getElementById('workbench'), verdict=document.getElementById('pdfVerdict'), output=document.getElementById('pdfResult'), file=document.getElementById('pdfFile');
async function verify(url,opts){root.querySelectorAll('button').forEach(b=>b.disabled=true);verdict.textContent='Verifying…';verdict.className='';output.textContent='';try{let response=await fetch(url,{cache:'no-store',...opts});if(!response.ok)throw Error('HTTP '+response.status);let result=await response.json();verdict.textContent=result.accepted?'PASS — accepted by lab policy':'REJECT / NOT VERIFIED — '+result.reason;verdict.className=result.accepted?'good':'fail';output.textContent=JSON.stringify(result,null,2);}catch(e){verdict.textContent='Verification unavailable';verdict.className='fail';output.textContent=e.message;}finally{root.querySelectorAll('button').forEach(b=>b.disabled=false)}}
root.querySelectorAll('[data-sample]').forEach(b=>b.addEventListener('click',()=>verify('/pdf/verify/'+b.dataset.sample)));
document.getElementById('verifyUpload').addEventListener('click',()=>{let f=file.files[0];if(!f||f.size>8388608){verdict.textContent='Select a PDF of at most 8 MiB';verdict.className='fail';return;}verify('/pdf/verify-upload',{method:'POST',headers:{'Content-Type':'application/pdf'},body:f});});})();
</script>'''
HTML = stage1.HTML.replace('<section><h2>PDF report artifacts</h2>', WORKBENCH+'<section><h2>PDF report artifacts</h2>',1).replace('Cryptographic verification and signing controls are not integrated in this version.', 'Use the workbench above for actual cryptographic verification.')

class Dashboard(stage1.Dashboard):
    def respond(self, data, content_type='application/json', attachment=None):
        self.send_response(200)
        self.send_header('Content-Type',content_type)
        self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('X-Frame-Options','DENY')
        if attachment: self.send_header('Content-Disposition',f'attachment; filename="{attachment}"')
        self.end_headers(); self.wfile.write(data)
    def json_result(self, result):
        self.respond(json.dumps(result,indent=2).encode())
    def host_ok(self):
        if self.headers.get('Host') != HOST:
            self.send_error(403); return False
        return True
    def do_GET(self):
        if not self.host_ok(): return
        path = urlsplit(self.path).path
        if path == '/': return self.respond(HTML.encode(),'text/html; charset=utf-8')
        if path.startswith('/pdf/verify/') or path.startswith('/pdf/download/'):
            key = path.rsplit('/',1)[-1]
            if key not in SAMPLES: self.send_error(404); return
            target = stage1.RUNTIME / SAMPLES[key]
            try:
                with target.open('rb') as f: data=f.read(MAX_PDF+1)
            except OSError:
                return self.json_result({'accepted':False,'reason':'sample_file_unavailable'})
            if len(data)>MAX_PDF: self.send_error(413); return
            if path.startswith('/pdf/download/'):
                return self.respond(data,'application/pdf',SAMPLES[key])
            return self.json_result(verify_pdf(data))
        self.path=path
        super().do_GET()
    def do_POST(self):
        if not self.host_ok(): return
        if urlsplit(self.path).path != '/pdf/verify-upload': self.send_error(404); return
        if self.headers.get('Origin') != 'http://'+HOST: self.send_error(403); return
        if self.headers.get_content_type() != 'application/pdf': self.send_error(415); return
        try: n=int(self.headers.get('Content-Length','0'))
        except ValueError: self.send_error(400); return
        if not 0<n<=MAX_PDF: self.send_error(413); return
        self.connection.settimeout(15)
        try: data=self.rfile.read(n)
        except OSError: self.send_error(408); return
        if len(data)!=n: self.send_error(400); return
        self.json_result(verify_pdf(data))

if __name__=='__main__':
    print('Stage 2 PDF workbench: http://127.0.0.1:8090/',flush=True)
    ThreadingHTTPServer(('127.0.0.1',8090),Dashboard).serve_forever()

#!/usr/bin/env python3
"""Portable, dependency-free assessment dashboard and deliverable tooling."""
import argparse, hashlib, html, json, pathlib, platform, re, shutil, subprocess, sys
sys.dont_write_bytecode = True
CVE=re.compile(r'^CVE-\d{4}-\d{4,19}$',re.I); CWE=re.compile(r'^CWE-\d{1,6}$',re.I); ATTACK=re.compile(r'^T\d{4}(?:\.\d{3})?$',re.I)


def load(p):
    """Load a JSON path, stdin (``-``), or an inline JSON document."""
    if p == '-':
        return json.load(sys.stdin)
    try:
        candidate = pathlib.Path(p)
        if candidate.is_file():
            with candidate.open(encoding='utf-8-sig') as f: return json.load(f)
    except (OSError, ValueError):
        pass
    try:
        return json.loads(p)
    except json.JSONDecodeError as e:
        raise ValueError(f'input JSON not found or invalid: {p}') from e

def write_result(p, obj):
    if p == '-':
        json.dump(obj, sys.stdout, ensure_ascii=False, indent=2); sys.stdout.write('\n'); return
    save(p, obj)

def env_capabilities():
    powershell = shutil.which('pwsh') or shutil.which('powershell')
    python = shutil.which('python') or sys.executable
    return {'schema_version':'1.0', 'execution_allowed':False,
            'platform':sys.platform, 'python':python,
            'powershell':powershell, 'orchestrator':'powershell' if powershell else 'python-fallback',
            'available':{'python':bool(python), 'powershell':bool(powershell)}}

def orchestration_plan(action, output):
    caps = env_capabilities()
    command = ([caps['powershell'], '-NoProfile', '-NonInteractive', '-File', action, output]
               if caps['powershell'] else [caps['python'], action, output])
    return {'mode':caps['orchestrator'], 'fallback_used':not bool(caps['powershell']),
            'command':command, 'executed':False}

def _safe_name(value):
    return re.sub(r'[^A-Za-z0-9._-]+', '_', str(value or 'finding')).strip('._')[:80] or 'finding'

def _retest(finding):
    service = finding.get('service') if isinstance(finding.get('service'), dict) else {}
    host = (finding.get('asset') or {}).get('hostname') if isinstance(finding.get('asset'), dict) else ''
    port = service.get('port') or finding.get('port')
    target = host or '<authorized-host>'
    suffix = f' -p {port}' if port else ''
    return [f'nmap -sV{suffix} {target}',
            f'curl --fail-with-body --silent --show-error https://{target}/health',
            'openssl s_client -connect <authorized-host>:443 -servername <authorized-host> </dev/null']

def remediation_plan(doc, output):
    root = pathlib.Path(output); root.mkdir(parents=True, exist_ok=True)
    items=[]
    for finding in doc.get('findings',[]):
        fid=str(finding.get('finding_id') or 'unidentified'); name=_safe_name(fid)
        title=finding.get('title') or 'Untitled finding'
        script = root / f'{name}.remediation.md'; retest = root / f'{name}.retest.txt'
        script.write_text(f'# Remediation: {title}\n\n- Finding: `{fid}`\n- Severity: `{finding.get("severity", "unknown")}`\n- Status: proposed; human review and change approval required.\n\n## Declarative steps\n\n1. Confirm the affected asset, evidence, owner, and change window.\n2. Apply the vendor-supported hardening configuration for the identified service.\n3. Preserve the before/after configuration and service validation output.\n\nThis file is an instruction pack only; it does not execute changes.\n', encoding='utf-8')
        retest.write_text('\n'.join(_retest(finding)) + '\n', encoding='utf-8')
        items.append({'finding_id':fid, 'title':title, 'severity':finding.get('severity','unknown'),
                      'remediation_file':script.name, 'retest_file':retest.name, 'executed':False})
    result={'schema_version':'1.0', 'status':'plan_only', 'execution_allowed':False,
            'findings':items, 'notes':['Commands are generated for review and are never executed.']}
    save(root / 'remediation.json', result)
    return result

def _markdown(doc):
    lines=['# Executive Security Assessment','',f'Schema: `{doc.get("schema_version", "unknown")}`','',
           '## Findings','']
    for f in doc.get('findings',[]):
        lines += [f'### {f.get("finding_id", "unidentified")}: {f.get("title", "Untitled")}',
                  f'- Severity: `{f.get("severity", "unknown")}`',
                  f'- Review status: `{f.get("review_status", "unreviewed")}`', '']
    return '\n'.join(lines) + '\n'

def _minimal_pdf(text, path):
    stream=('BT /F1 10 Tf 50 760 Td ('+text.replace('\\','\\\\').replace('(','\\(').replace(')','\\)').replace('\n',' ) Tj 0 -14 Td (')+') Tj ET').encode('latin-1','replace')
    objects=[b'<< /Type /Catalog /Pages 2 0 R >>',b'<< /Type /Pages /Kids [3 0 R] /Count 1 >>',b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',b'<< /Length '+str(len(stream)).encode()+b' >>\nstream\n'+stream+b'\nendstream']
    data=b'%PDF-1.4\n'; offsets=[]
    for i,obj in enumerate(objects,1): offsets.append(len(data)); data += f'{i} 0 obj\n'.encode()+obj+b'\nendobj\n'
    xref=len(data); data += f'xref\n0 {len(objects)+1}\n0000000000 65535 f \n'.encode()+b''.join(f'{o:010d} 00000 n \n'.encode() for o in offsets)+f'trailer\n<< /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n'.encode(); path.write_bytes(data)

def build_deliverable(doc, output):
    root=pathlib.Path(output); root.mkdir(parents=True, exist_ok=True)
    (root/'assessment.json').write_text(json.dumps(doc,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    (root/'executive-report.md').write_text(_markdown(doc),encoding='utf-8')
    _minimal_pdf('Executive Security Assessment', root/'executive-report.pdf')
    return {'schema_version':'1.0','status':'built','execution_allowed':False,
            'deliverables':['assessment.json','executive-report.md','executive-report.pdf'],
            'manifest':'pending: run Update-Manifest.ps1 -Mode Create after review'}
def save(p,obj):
    with open(p,'w',encoding='utf-8',newline='\n') as f: json.dump(obj,f,ensure_ascii=False,indent=2); f.write('\n')
def ids(f):
    m=f.get('vulnerability_metadata') or {}; out=[]
    for k in ('cve','cwe'):
        v=m.get(k) or {}; out += [str(x).upper() for x in v.get('ids',[]) if isinstance(x,str)]
    for key in ('attack_mapping','attack'):
        value=m.get(key) or f.get(key) or []
        if isinstance(value,dict): value=value.get('techniques',value.get('ids',[]))
        for x in value if isinstance(value,list) else []:
            out.append(str(x.get('id',x) if isinstance(x,dict) else x).upper())
    return out
def asset_key(f):
    a=f.get('asset') or f.get('asset_refs') or {}; s=f.get('service') or {}
    if isinstance(a,list): a=a[0] if a else {}
    if isinstance(a,str): return a.lower()
    host=a.get('ip') or a.get('hostname') or a.get('url') or a.get('asset_id') or ''
    port=s.get('port') if isinstance(s,dict) else f.get('port')
    return (str(host).lower()+(':'+str(port) if port else '')) or str(f.get('finding_id','')).lower()
def correlate(doc):
    groups=[]; ambiguous=[]
    for f in doc.get('findings',[]):
        key=(asset_key(f),tuple(sorted(ids(f))))
        exact=next((g for g in groups if g['_key']==key and key[1]),None)
        if exact: exact['sources']=sorted(set(exact['sources']+[str(f.get('source_ref') or f.get('source') or f.get('tool') or 'unknown')])); exact['aliases']+= [f.get('finding_id')]; exact['evidence']+=f.get('evidence',[]) if isinstance(f.get('evidence',[]),list) else []
        else: groups.append({'_key':key,'finding_id':f.get('finding_id'),'title':f.get('title'),'asset_key':key[0],'aliases':[],'sources':[str(f.get('source_ref') or f.get('source') or f.get('tool') or 'unknown')],'evidence':f.get('evidence',[]) if isinstance(f.get('evidence',[]),list) else []})
    for g in groups: g.pop('_key',None)
    return {'schema_version':'1.1','correlation':{'policy':'conservative','ambiguous_candidates':ambiguous},'findings':groups}
def dashboard(doc,out):
    payload=json.dumps(doc,ensure_ascii=False).replace('</','<\\/')
    page='''<!doctype html><html lang="en"><meta charset="utf-8"><title>Loto assessment dashboard</title><style>body{font:14px system-ui;margin:2rem}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:.4rem}input,select{margin:.2rem;padding:.4rem}</style><h1>Assessment dashboard</h1><label>Search <input id="q"></label> <label>Severity <select id="sev"><option value="">all</option><option>critical</option><option>high</option><option>medium</option><option>low</option></select></label> <button id="download">Download JSON</button><table><thead><tr><th>ID</th><th>Title</th><th>Severity</th><th>Review</th></tr></thead><tbody id="rows"></tbody></table><script>const data=JSON.parse(__PAYLOAD__);const rows=document.querySelector('#rows');function render(){let q=document.querySelector('#q').value.toLowerCase(),s=document.querySelector('#sev').value;rows.innerHTML='';(data.findings||[]).map((f,i)=>({f,i})).filter(x=>(!q||JSON.stringify(x.f).toLowerCase().includes(q))&&(!s||String(x.f.severity||'').toLowerCase()===s)).forEach(x=>{let f=x.f,i=x.i,tr=document.createElement('tr');tr.innerHTML='<td>'+esc(f.finding_id)+'</td><td>'+esc(f.title)+'</td><td>'+esc(f.severity)+'</td><td><select data-i="'+i+'"><option>unreviewed</option><option>confirmed</option><option>false_positive</option></select></td>';let select=tr.querySelector('select');select.value=f.review_status||'unreviewed';select.onchange=()=>{data.findings[i].review_status=select.value};rows.append(tr)});};function esc(x){return String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}document.querySelectorAll('input,select').forEach(x=>x.oninput=render);document.querySelector('#download').onclick=()=>{let b=new Blob([JSON.stringify(data,null,2)+'\\n'],{type:'application/json'}),a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='assessment.updated.json';a.click()};render();</script></html>'''.replace('__PAYLOAD__',payload)
    pathlib.Path(out).write_text(page,encoding='utf-8')
def validate(doc,catalogs):
    errors=[]; known=set()
    for c in catalogs:
        try:
            data=json.load(open(c,encoding='utf-8-sig')); known |= set(str(x).upper() for x in (data.get('ids',[]) if isinstance(data,dict) else data if isinstance(data,list) else []))
        except Exception as e: errors.append(f'catalog:{c}:{e}')
    for f in doc.get('findings',[]):
        for i in ids(f):
            if i.startswith('CVE-') and not CVE.fullmatch(i): errors.append('invalid:'+i)
            elif i.startswith('CWE-') and not CWE.fullmatch(i): errors.append('invalid:'+i)
            elif i.startswith('T') and not ATTACK.fullmatch(i): errors.append('invalid:'+i)
            elif known and i not in known: errors.append('unknown:'+i)
    return errors
def main(argv=None):
    p=argparse.ArgumentParser(); sub=p.add_subparsers(dest='cmd',required=True)
    for n in ('dashboard','correlate','validate-refs'):
        q=sub.add_parser(n); q.add_argument('input'); q.add_argument('-o','--output',required=True); q.add_argument('--catalog',action='append',default=[])
    q=sub.add_parser('remediate'); q.add_argument('input'); q.add_argument('-o','--output',default='remediation')
    q=sub.add_parser('build-deliverable'); q.add_argument('input'); q.add_argument('-o','--output',default='deliverable'); q.add_argument('--root',default='.')
    q=sub.add_parser('doctor'); q.add_argument('-o','--output',default='-'); q.add_argument('--root',default='.')
    q=sub.add_parser('env-capabilities'); q.add_argument('-o','--output',default='-')
    q=sub.add_parser('import', help='Importar un archivo local a assessment 1.1')
    q.add_argument('input'); q.add_argument('-o', '--output', required=True)
    q.add_argument('--format', choices=('auto', 'assessment', 'json', 'csv', 'sarif', 'nmap', 'openvas', 'nessus', 'burp', 'wazuh', 'bloodhound', 'legion', 'zap', 'nuclei', 'trivy', 'ioc', 'email'), default='auto')
    q.add_argument('--classification', choices=('Pública', 'Interna', 'Confidencial', 'Restringida'), default='Confidencial')
    q.add_argument('--environment', choices=('advisory', 'lab', 'development', 'test', 'production', 'forensic'), default='advisory')
    q.add_argument('--max-records', type=int, default=50000)
    q=sub.add_parser('diff', help='Comparar dos assessments locales')
    q.add_argument('previous'); q.add_argument('current'); q.add_argument('-o', '--output', required=True)
    q=sub.add_parser('seal-case', help='Inspeccionar y respaldar un caso con age')
    q.add_argument('case'); q.add_argument('-o', '--output')
    q.add_argument('--classification', choices=('Pública', 'Interna', 'Confidencial', 'Restringida'))
    a=p.parse_args(argv)
    if a.cmd == 'diff':
        try:
            from loto_assessment_diff import compare, write_dashboard
            result = compare(a.previous, a.current)
            write_dashboard(result, a.output, a.previous, a.current)
        except (OSError, ValueError, UnicodeError) as error:
            print(f'Error de comparación: {error}', file=sys.stderr)
            return 1
        write_result('-', {'status': 'generated', 'dashboard': a.output, 'classification': result['classification'],
                           'human_review_required': True})
        return 0
    if a.cmd == 'seal-case':
        from loto_case_seal import seal_case
        from loto_cline_sync import SyncError
        try:
            result = seal_case(a.case, a.output, a.classification)
        except (OSError, ValueError, SyncError) as error:
            print(f'Error de sellado: {error}', file=sys.stderr)
            return 1
        write_result('-', result)
        return 0
    if a.cmd == 'import':
        try:
            from loto_assessment_import import import_file
            result = import_file(a.input, a.output, a.format, a.classification, a.environment, a.max_records)
        except (OSError, ValueError) as error:
            print(f'Error de importación: {error}', file=sys.stderr)
            return 1
        write_result('-', result)
        return 0
    if a.cmd=='env-capabilities':
        write_result(a.output, env_capabilities()); return
    if a.cmd=='doctor':
        root=pathlib.Path(a.root); catalogs=[]
        for folder in (root/'.loto-local'/'catalogs', root/'catalogs'):
            if folder.is_dir(): catalogs.extend(str(x.relative_to(root)) for x in folder.glob('*.json'))
        canonical=root/'.github'; mirror=root/'.clinerules'
        sync = canonical.is_dir() and mirror.is_dir()
        result={'schema_version':'1.0','status':'ready','execution_allowed':False,
                'platform':platform.platform(),'tools':env_capabilities(), 'catalogs':sorted(catalogs),
                'sync':{'canonical_present':canonical.is_dir(),'mirror_present':mirror.is_dir(),'available':sync},
                'notes':['No commands, scans, or network requests were executed.']}
        write_result(a.output, result); return
    d=load(a.input)
    if a.cmd=='dashboard': dashboard(d,a.output)
    elif a.cmd=='correlate': write_result(a.output,correlate(d))
    elif a.cmd=='remediate':
        result=remediation_plan(d,a.output); json.dump(result,sys.stdout,ensure_ascii=False,indent=2); sys.stdout.write('\n')
    elif a.cmd=='build-deliverable':
        result=build_deliverable(d,a.output)
        script=pathlib.Path(a.root)/'scripts'/'Update-Manifest.ps1'; ps=shutil.which('pwsh') or shutil.which('powershell')
        if ps and script.is_file():
            completed=subprocess.run([ps,'-NoProfile','-NonInteractive','-File',str(script),'-Mode','Create','-Root',str(pathlib.Path(a.root).resolve())],capture_output=True,text=True)
            result['manifest_status']='created' if completed.returncode==0 else 'failed'
            if completed.returncode: result['manifest_error']=completed.stderr.strip()[-1000:]
        write_result('-',result)
    else:
        e=validate(d,a.catalog); write_result(a.output,{'status':'validated' if not e else 'invalid','errors':e}); sys.exit(bool(e))
if __name__=='__main__': sys.exit(main())

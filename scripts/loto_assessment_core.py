#!/usr/bin/env python3
"""Portable, dependency-free assessment dashboard, correlation and reference validation."""
import argparse, html, json, re, pathlib, sys
CVE=re.compile(r'^CVE-\d{4}-\d{4,19}$',re.I); CWE=re.compile(r'^CWE-\d{1,6}$',re.I); ATTACK=re.compile(r'^T\d{4}(?:\.\d{3})?$',re.I)

def load(p):
    with open(p,encoding='utf-8-sig') as f: return json.load(f)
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
def main():
    p=argparse.ArgumentParser(); sub=p.add_subparsers(dest='cmd',required=True)
    for n in ('dashboard','correlate','validate-refs'):
        q=sub.add_parser(n); q.add_argument('input'); q.add_argument('-o','--output',required=True); q.add_argument('--catalog',action='append',default=[])
    a=p.parse_args(); d=load(a.input)
    if a.cmd=='dashboard': dashboard(d,a.output)
    elif a.cmd=='correlate': save(a.output,correlate(d))
    else:
        e=validate(d,a.catalog); save(a.output,{'status':'validated' if not e else 'invalid','errors':e}); sys.exit(bool(e))
if __name__=='__main__': main()

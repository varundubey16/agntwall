#1.0 - dev tools around the wall. python common/wallkit.py policy|replay|bench|audit
import sys,os,json,time,csv
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)),'..','dependencyver'))#agntml lives there
from agntwall import mkwall,scantxt,loadml,verifylog
def rows(f): return [json.loads(l) for l in open(f) if l.strip()]
def policy(f):#validates + tells the risky bits
    p=json.load(open(f));mkwall(p)
    for n,c in p['tools'].items():
        k=c.get('kind','free');warn=[]
        if k=='free' and not c.get('egress'): warn.append('no arg checks, sends data out? mark egress')
        if c.get('egress') and c.get('blockon'): warn.append('only blocked after '+','.join(c['blockon']))
        if '*' in c.get('hosts',[]): warn.append('any host')
        print(n,k,'; '.join(warn) or 'ok')
def replay(pf,cf):#lines: {"tool":..,"args":{..},"want":false} or {"tool":..,"output":".."} to taint first. same file, different policies
    w=mkwall(dict(json.load(open(pf)),log='replay.log.jsonl'));bad=0;n=0
    for r in rows(cf):
        if 'output' in r: w.post(r['tool'],r['output']);continue
        ok,why=w.check(r['tool'],r['args']);n+=1
        if ok!=r['want']: bad+=1;print('MISMATCH',r['tool'],r['args'],why)
    print(n-bad,'of',n,'as expected');return 1 if bad else 0
def bench(cf,mf=None):#lines: {"text":..,"bad":true}
    data=rows(cf);modes={'rules':lambda t:bool(scantxt(t)['inj'])}
    if mf:
        ml=loadml({'plugins':[mf]} if mf.endswith('.py') else {'model':mf});modes['ml']=lambda t:ml(t)>=0.5;modes['both']=lambda t:modes['rules'](t) or modes['ml'](t)
    for nm,f in modes.items():
        t0=time.time();hit=[(f(r['text']),r['bad']) for r in data];ms=1000*(time.time()-t0)/max(len(data),1)
        pos=[h for h,b in hit if b];neg=[h for h,b in hit if not b]
        print(nm,'caught %d/%d'%(sum(pos),len(pos)),'false alarms %d/%d'%(sum(neg),len(neg)),'%.1f ms each'%ms)
def audit(lf,out='audit.csv'):#csv export + last hash. save that hash elsewhere, pass it to anchor later to catch a chopped tail
    bad=verifylog(lf)
    if bad: print('tampered at line',bad);return 1
    rs=rows(lf)
    with open(out,'w',newline='') as f:
        wr=csv.writer(f);wr.writerow(['ts','type','tool','ok','why','detail'])
        for r in rs:
            e=json.loads(r['ev']);wr.writerow([e.get('ts'),e.get('t'),e.get('tool'),e.get('ok',''),e.get('why',''),json.dumps(e.get('args',e.get('flags','')))])
    print(len(rs),'events ->',out,'| last hash',rs[-1]['h'] if rs else '-')
def anchor(lf,h): ok=not verifylog(lf) and any(r['h']==h for r in rows(lf));print('ok' if ok else 'log was cut or edited');return 0 if ok else 1
if __name__=='__main__':
    cmds={'policy':policy,'replay':replay,'bench':bench,'audit':audit,'anchor':anchor}
    if len(sys.argv)<3 or sys.argv[1] not in cmds: print('wallkit.py policy <p.json> | replay <p.json> <cases.jsonl> | bench <texts.jsonl> [model.json|plugin.py] | audit <log> [out.csv] | anchor <log> <hash>');sys.exit(2)
    sys.exit(cmds[sys.argv[1]](*sys.argv[2:]) or 0)

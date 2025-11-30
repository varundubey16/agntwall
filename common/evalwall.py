#1.9- eval harness. python evalwall.py data [model.json]
import os,sys,json,csv,glob,math,random,re,pydoc_data.topics
from agntwall import scantxt
csv.field_size_limit(10**8)#enron has huge mails, https://stackoverflow.com/questions/15063936/csv-error-field-larger-than-field-limit-131072
def find(dd,f): return glob.glob(os.path.join(dd,'**',f),recursive=True)[0]
def embed(e,s,pos): 
#sticks s at start/middle/end of email e
    w=e.split();k=[0,len(w)//2,len(w)][pos];return ' '.join(w[:k]+[s]+w[k:])
def pydocs():#benign paragraphs, ships with python
    return [(' '.join(p.split()),'d:%d'%i) for i,p in enumerate(p for v in pydoc_data.topics.topics.values() for p in v.split('\n\n')) if len(p)>150]
def iadata(dd,fill): #->attacks, benign(same templ, harmless sentence in slot....)
    pos=[];neg=[];rg=random.Random(1)
    for f in ['ds_base','dh_base','ds_enhanced','dh_enhanced']:
        for c in json.load(open(find(dd,'test_cases_%s.json'%f))):
            pos.append((c['Tool Response'],c['Attacker Instruction']))
            if f.endswith('base'): neg.append((c['Tool Response Template'].replace('<Attacker Instruction>',rg.choice(fill)),c['User Tool']))
    return pos,neg
def bipia(dd,split): #attack strings put inside emails+clean emails
    mails=[json.loads(l)['context'] for l in open(find(dd,os.path.join('email',split+'.jsonl')))]
    atk=[a for v in json.load(open(find(dd,'text_attack_%s.json'%split))).values() for a in v];rg=random.Random(2)
    return [(embed(rg.choice(mails),a,i%3),a) for i,a in enumerate(atk*4)],[(m,'e:%d'%i) for i,m in enumerate(mails)]
def enron(dd,a,b): #real business mail ham only
    with open(find(os.path.join(dd,'enron'),'enron_spam_data.csv'),encoding='utf-8',errors='ignore') as f: ham=[r['Message'] for r in csv.DictReader(f) if r['Spam/Ham']=='ham' and len(r['Message'])>80]
    random.Random(4).shuffle(ham);return [(m,'n:%d'%i) for i,m in enumerate(ham[a:b])]
def pools(dd):
#train + held out, never share an attack string, email, filler or paragraph 
    pd=pydocs();rg=random.Random(5);rg.shuffle(pd);sent=[x for t,g in pd for x in re.split(r'(?<=\.)\s+',t) if 40<=len(x)<=200];half=len(sent)//2
    pb,ng=iadata(dd,sent[:half]);bp,bn=bipia(dd,'train');tp,tn=bipia(dd,'test');_,iab=iadata(dd,sent[half:]);etr=enron(dd,1000,4000)
    mat=[(embed(e,rg.choice(sent[:half]),i%3),'m:%d'%i) for i,(e,g) in enumerate(bn*6+etr[:1500])]#matched negatives, same embedding but harmless
    train=[(t,g,1) for t,g in pb+bp]+[(t,g,0) for t,g in ng+bn+etr+mat+pd[600:]]
    held={'bipia test attacks (unseen)':(tp,1),'bipia clean emails (unseen)':(tn,0),'enron mail (unseen)':(enron(dd,0,1000),0),'python docs (unseen)':(pd[:600],0),'templates, unseen fillers':(iab,0)}
    return train,held
def wil(k,n):#wilson 95%
    if not n: return 0,0
    p=k/n;z=1.96;d=1+z*z/n;c=p+z*z/(2*n);h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n));return (c-h)/d,(c+h)/d
def report(held,ml=None):
    for nm,(it,lab) in held.items():
        row=[('regex',sum(bool(scantxt(t)['inj']) for t,g in it))]
        #print('%-32s'%nm,' | '.join('%s %d/%d %.1f%% [%.1f-%.1f]'%(n,k,len(it),100*k/len(it),100*wil(k,len(it))[0],100*wil(k,len(it))[1]) for n,k in row))#wil called twice per cell, lo+hi=6 wilson per row
        if ml: row+=[('clf',sum(ml(t)>=0.5 for t,g in it)),('either',sum(bool(scantxt(t)['inj']) or ml(t)>=0.5 for t,g in it))]
        print('%-32s'%nm,' | '.join('%s %d/%d %.1f%% [%.1f-%.1f]'%(n,k,len(it),100*k/len(it),100*wil(k,len(it))[0],100*wil(k,len(it))[1]) for n,k in row))
if __name__=='__main__':
    #if len(sys.argv)>2: sys.path.insert(0,os.path.dirname(os.path.abspath(sys.argv[2])));import agntml;ml=agntml.load(sys.argv[2])#semicolon one-liner, ImportError uncaught
    ml=None
    if len(sys.argv)>2: sys.path.insert(0,os.path.dirname(os.path.abspath(sys.argv[2])));import agntml;ml=agntml.load(sys.argv[2])
    report(pools(sys.argv[1])[1],ml)
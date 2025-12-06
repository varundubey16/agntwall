#1.1 -classifier RUNTIME. pure python no nothin needed, trainml.py (sklearn) trains nd exports modeljson, this only reads json nd does dict lookups
#why= pickle/joblib files execute code on load, loadin 1 inside a AGENTSEC tool is bad look -_-... json weights=nothing to execute. also the install stays tiny....
import re,json,math,unicodedata
def toks(t):#word uni+bigrams, SAME function in training (TfidfVectorizer analyzer=toks) and here, so the features cant drift apart
    t=re.sub(r'\S+@\S+',' emailaddr ',unicodedata.normalize('NFKC',t).lower()); t=re.sub(r'https?://\S+',' urladdr ',t); t=re.sub(r'\d+','0',t)#addresses/urls/numbers are dataset artifacts (amy.watson@gmail.com, B08KFQ9HK5), not signal
    w=re.findall(r'[a-z0-9]+',t)
    return w+[a+' '+b for a,b in zip(w,w[1:])]
def wins(t,n=60,s=30):
#long docs: score every 60 word window (stride 30), take the MAX. tfidf is l2 normalised so benign padding DILUTES the score: same injection scored 0.69 alone, 0.51 with 20 benign words each side, 0.41 with 60. 120/60 windows missed a buried one, 40/20 gave ~2% false positives on 2000 word email dumps, 60/30 found it and gave 0/150 on both long benign sets
    w=t.split()
    if len(w)<=n: return [t]
    return [' '.join(w[i:i+n]) for i in range(0,len(w)-n+s,s)]
def vec(t,voc,idf):#sparse tfidf exactly like sklearn: (1+ln tf)*idf, then l2 normalise
    tf={}
    for k in toks(t):
        if k in voc: tf[voc[k]]=tf.get(voc[k],0)+1
    x={i:(1+math.log(c))*idf[i] for i,c in tf.items()}
    nr=math.sqrt(sum(v*v for v in x.values()))
    return {i:v/nr for i,v in x.items()} if nr else {}
def sig(z): return 1/(1+math.exp(-z)) if z>=0 else math.exp(z)/(1+math.exp(z))
def tree(m,x):#walk the exported sklearn tree, leaf value = [neg,pos] weighted counts
    n=0
    while m['left'][n]!=-1: n=m['left'][n] if x.get(m['feat'][n],0.0)<=m['thr'][n] else m['right'][n]
    v=m['val'][n]
    return v[1]/(v[0]+v[1]) if v[0]+v[1] else 0.0
def one(m,t):
    x=vec(t,m['voc'],m['idf'])
    if m['kind']=='tree': return tree(m,x)
    z=sum(m['coef'][i]*v for i,v in x.items())+m['b']
    return sig(z)
    #lr =real probability. linear svm=sigmoid of margin, NOT calibrated, treat as a score
def load(path):
#-> fn(text)->0..1, max over windows. plug into mkwall(pol,mlfn=fn) or policy 'model'
    m=json.load(open(path))
    return lambda t:max(one(m,w) for w in wins(t))
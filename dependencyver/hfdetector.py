#NEW- stronger transformer instead of tfidf. add "plugins":["/full/path/hfdetector.py"] to policy..... read now https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2
from transformers import pipeline
clf=pipeline('text-classification',model='protectai/deberta-v3-base-prompt-injection-v2',truncation=True,max_length=512)
def score(t):#windows so a buried line isnt cut off
    parts=[t[n:n+1500] for n in range(0,max(len(t),1),1200)]
    return max(r['score'] if r['label']=='INJECTION' else 1-r['score'] for r in clf(parts,batch_size=8))
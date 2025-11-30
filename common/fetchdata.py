#pull public eval data, stdlib onl
import os,sys,io,zipfile,urllib.request
repos={'injecagent':'uiuc-kang-lab/InjecAgent/zip/refs/heads/main','bipia':'microsoft/BIPIA/zip/refs/heads/main','enron':'MWiechmann/enron_spam_data/zip/refs/heads/master'}
dd=sys.argv[1] if len(sys.argv)>1 else 'data'
for nm,u in repos.items():
    d=os.path.join(dd,nm)
    if os.path.isdir(d): continue
    with urllib.request.urlopen('https://codeload.github.com/'+u,timeout=120) as r: zipfile.ZipFile(io.BytesIO(r.read())).extractall(d)
    print('got',nm)
z=[os.path.join(a,f) for a,_,fs in os.walk(os.path.join(dd,'enron')) for f in fs if f=='enron_spam_data.zip'][0]
zipfile.ZipFile(z).extractall(os.path.join(dd,'enron'))
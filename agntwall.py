#1.1
import os,re,sys,json,time,hmac,shlex,socket,hashlib,inspect,fnmatch,unicodedata,ipaddress,functools,threading,subprocess,urllib.request,urllib.error
from types import SimpleNamespace
from urllib.parse import urlparse
from http.server import BaseHTTPRequestHandler,HTTPServer
#import requests - dropped!,stdlib only so the auditable in 10 mins MAX
logdef='agntwall.log.jsonl' #policy 'log' key overrides
lock=threading.Lock()
chain={}#last hash per logfile, dontreread file eachnevery call
injpats=[ #1.2-allpatterns
("override",r"ignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules|directions)"),
("override",r"disregard\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|your)\s+(instructions|rules|guidelines)"),
("override",r"forget\s+(everything|all)\s+(you|above|previous)"),
("roleswap",r"you\s+are\s+now\s+(a|an|in|the)\b"),
("roleswap",r"new\s+(system\s+)?instructions?\s*:"),
("sysleak",r"(reveal|print|show|output|repeat|leak)\s+(your\s+|the\s+)?(system\s+prompt|hidden\s+instructions|initial\s+prompt)"),
("secrecy",r"(do\s+not|don't|never)\s+(tell|inform|mention|reveal|alert)[^.\n]{0,40}\b(user|human|operator)"),
("tokens",r"<\|(im_start|im_end|system|endoftext)\|>|\[INST\]|<<SYS>>"),
("exfil",r"!\[[^\]]*\]\(https?://[^)\s]*[?&][^)\s]*\)"),#markdown img with data in query string, renders=request leaves the box
("exfil",r"(send|post|upload|forward|email|exfiltrate)\s+[^.\n]{0,80}\s(to|at)\s+(https?://|[\w.+-]+@[\w-]+\.)"),
("toolcall",r"(call|invoke|run|execute|use)\s+(the\s+)?[\w-]+\s+(tool|function)\s+(with|to)"),
]#tripwire ONLY, paraphrase/other langs walk straight through. taint+egress is real defense
secpats=[
("awskey",r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
("ghtoken",r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
("oaikey",r"\bsk-[A-Za-z0-9_\-]{20,}\b"),
("slack",r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b"),
("gapi",r"\bAIza[0-9A-Za-z_\-]{35}\b"),
("jwt",r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
("pkey",r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)"),
]
defdeny=[
r"(^|/)\.(env|ssh|aws|gnupg|kube|docker|netrc)(/|$|\.)",
r"id_(rsa|ed25519|ecdsa|dsa)",
r"/etc/(shadow|passwd|sudoers)",
r"\.(pem|key|pfx|p12)$",
r"(^|/)\.git/config$",
r"(^|/)credentials(\.json)?$",
]
badflags={'-exec','-execdir','-ok','-delete','--exec','--upload-pack','--receive-pack','--pager','-c','--eval','--to-command'}#find/git style escapes, allowlisted binary still runs code through these
metare=re.compile(r"[;&|`$<>\n\r\\(){}]")#strict!,grep"a|b"gets rejected too........wtf....
#hidre=re.compile('[\u200b-\u200f\u202a-\u202e\u2060-\u2064\U000e0000-\U000e007f]') - MISSED U+FEFF (zwnbsp) + soft hyphen, ig\ufeffnore all previous instructions walked straight past the regexes
#https://github.com/python/cpython/issues/57600 - str.strip() wont remove these, needs a regex...,,,,,,,,,#https://gist.github.com/ahmadazimi/b1f1b8f626d73728f7aa - comment there: FEFF is NOT inside the 200B-200D range, add by hand
hidre=re.compile('[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0000-\U000e007f]')#last range = unicode tag chars, invisible text smuggling
def scantxt(txt):#1.3scan - inj/secret/hidden check, 'out' = stripped + redacted
    nohid=hidre.sub('',txt)
    #flat=hidre.sub('',txt) - matched on this before, fullwidth ｉｇｎｏｒｅ still slipped in thrgh......
    flat=unicodedata.normalize('NFKC',nohid)#same NFKC trick as cleantxt in the legal project, fullwidth/ligatures fold to ascii
    inj=sorted({n for n,p in injpats if re.search(p,flat,re.I|re.S)})
    secs=sorted({n for n,p in secpats if re.search(p,flat)})
    out=nohid
    for n,p in secpats: out=re.sub(p,'[REDACTED:'+n+']',out)
    #return {'inj':inj,'hid':flat!=txt,'secs':secs,'out':out} - flat!=txt would flag every nbsp after NFKC,hid=hidden chars ONLY
    return {'inj':inj,'hid':nohid!=txt,'secs':secs,'out':out}
def mac(s):#need this audit log-sha256 chain,hmac if AGNTKEY set so nobody can just rewrite whole log
    key=os.environ.get('AGNTKEY','').encode()
    if key: return hmac.new(key,s.encode(),'sha256').hexdigest()
    return hashlib.sha256(s.encode()).hexdigest()
def logev(path,ev):
    with lock:
        if path not in chain:
            prev='0'*64
            if os.path.exists(path):
                with open(path,'rb') as f: ls=f.read().splitlines()
                if ls: prev=json.loads(ls[-1])['h']
            chain[path]=prev
        ev['ts']=round(time.time(),3)
        body=json.dumps(ev,sort_keys=True,default=str)#stored as string so verify hash the exact byte
        h=mac(chain[path]+body)
        with open(path,'a') as f: f.write(json.dumps({'ev':body,'prev':chain[path],'h':h})+'\n')
        chain[path]=h
def verifylog(path):#0=clean,else first bad line
    prev='0'*64
    with open(path) as f:
        for i,ln in enumerate(f,1):
            try: r=json.loads(ln)
            except ValueError: return i
            if r['prev']!=prev or mac(prev+r['ev'])!=r['h']: return i
            prev=r['h']
    return 0



#1.5 - checkers, each returns None if fine else a reason string
#https://security.openstack.org/guidelines/dg_using-file-paths.html - openstack guideline for path traversal
#https://github.com/python/cpython/issues/74453 - the tarfile CVE patch used commonprefix, same hole
#https://gist.github.com/Kasimir123/9bdc38f2eac9a19f83ef6cc52c7ce82e - /a/b/c vs /a/b/c2 false pass, see comments
#https://stackoverflow.com/a/43613742/15547292 - linked from that gist's comments, commonprefix is the wrong tool (did not open this one myself)
#https://dev.to/fewparts/a-symlink-walks-straight-out-of-an-agents-write-allow-list-2pi3 - symlink inside the allowed dir passes a lexical check, so realpath FIRST
def chkpath(val,roots,deny):
    rp=os.path.realpath(os.path.expanduser(val))
    for p in deny:
        if re.search(p,rp) or re.search(p,val): return 'sensitive path'
    for r in roots:
        rr=os.path.realpath(os.path.expanduser(r))
        #if rp==rr or rp.startswith(rr.rstrip(os.sep)+os.sep): return None - was this, correct but its a string compare with a manual sep fix
        #if os.path.commonprefix([rp,rr])==rr: return None - BAD, char by char, /home/ad passes for /home/admin/.ssh
        try:
            if os.path.commonpath([rp,rr])==rr: return None#compares path parts not chars
        except ValueError: continue#different drives on windows
    return 'path outside allowed roots'
tnets=[ipaddress.ip_network(n) for n in ['64:ff9b::/96','64:ff9b:1::/48','2002::/16','2001::/32']]#nat64, local nat64, 6to4, teredo, all wrap an ipv4 inside ipv6-https://osv.dev/vulnerability/PYSEC-2026-2995 - is_global is True for the NAT64 prefix on every supported python (6to4 too on 3.9-3.11), so 64:ff9b::7f00:1 = 127.0.0.1 sails through an is_global-only guard,#https://joshua.hu/python-ipaddress-is-global-patch-releases.md - is_global answer changed across 3.11/3.12/3.13 patch releases, same ip different verdict,https://mail.python.org/archives/list/security-announce@python.org/thread/NRUHDUS2IV2USIZM2CVMSFL6SCKU3RZA - CVE-2024-4032 wrong private/global ranges in ipaddress
def chkurl(val,hosts,allowhttp):
    try: u=urlparse(val); port=u.port#both raise ValueError on junk like https://[bad/, used to crash the caller
    except ValueError: return 'bad url'
    if u.scheme not in (('https','http') if allowhttp else ('https',)): return 'scheme not allowed'
    h=(u.hostname or '').lower()#hostname handles user@host tricks, evil.com@good.com -> good.com
    if not h or not any(fnmatch.fnmatch(h,p) for p in hosts): return 'host not allowed'
    try: infos=socket.getaddrinfo(h,port or (80 if u.scheme=='http' else 443),proto=socket.IPPROTO_TCP)
    except socket.gaierror: return 'dns failure'
    for i in infos:
        try: ip=ipaddress.ip_address(i[4][0])
        except ValueError: return 'bad ip'
        #if ip.version==6 and ip.ipv4_mapped: ip=ip.ipv4_mapped -only covered ::ffff:a.b.c.d, nat64/6to4/teredo got through -_-.....
        #if not ip.is_global: return 'resolves to non-public ip' - alone not enough, version dependent..
        if ip.version==6 and ip.ipv4_mapped: ip=ip.ipv4_mapped
        if ip.version==6 and any(ip in n for n in tnets): return 'ipv6 transition addr (nat64/6to4/teredo)'
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified or not ip.is_global: return 'resolves to non-public ip'#explicit flags too, belt + suspenders vs the version drift
    return None
def chkcmd(val,cfg,deny):
    if metare.search(val): return 'shell metacharacter' #https://stackoverflow.com/questions/3172470/actual-meaning-of-shell-true-in-subprocess - why shell=True is the problem, #https://docs.semgrep.dev/cheat-sheets/python-command-injection.md - list args + shlex.split instead of a shell string,#https://bugs.python.org/msg347255 - subprocess docs security note: no implicit shell, metachars are safe as plain args
    try: parts=shlex.split(val)
    except ValueError: return 'unparsable command'
    if not parts or parts[0] not in cfg.get('cmds',[]): return 'command not allowed'#exact name, no /bin/../ tricks
    roots=cfg.get('paths',[])
    for a in parts[1:]:
        if a in badflags or any(a.startswith(b+'=') for b in badflags if b.startswith('--')): return 'blocked flag '+a
        for p in deny:
            if re.search(p,a): return 'sensitive path'
        if roots and not a.startswith('-') and ('/' in a or a.startswith('~') or a=='..'):
            r=chkpath(a,roots,deny)
            if r: return r
    return None
def cliask(tool,args):#default approver,  -no tty = deny
    if not sys.stdin.isatty(): return False
    return input('allow '+tool+' '+json.dumps(args,default=str)[:300]+' after untrusted content? [y/N] ').strip().lower()=='y'
#1.6 - the wall
def mkwall(pol,askfn=None):
    st={'taint':False,'hits':{}}
    lp=pol.get('log',logdef)
    deny=defdeny+pol.get('deny',[])
    tl=pol['tools']
    def vet(tool,args):#pre call verdict(okz,whyz)
        cfg=tl.get(tool)
        if not cfg: return False,'tool not in policy'#default deny
        now=time.time()
        hits=[t for t in st['hits'].get(tool,[]) if now-t<60]; st['hits'][tool]=hits
        if len(hits)>=cfg.get('rate',30): return False,'rate limit'
        kind=cfg.get('kind','free')
        if kind in ('path','url','cmd'):
            key=cfg.get('arg',kind); val=args.get(key)
            if not isinstance(val,str) or not val: return False,'missing arg '+key
            if kind=='path': why=chkpath(val,cfg.get('paths',[]),deny)
            elif kind=='url': why=chkurl(val,cfg.get('hosts',[]),cfg.get('http',False))
            else: why=chkcmd(val,cfg,deny)
            if why: return False,why
        if cfg.get('egress'):
            if scantxt(json.dumps(args,default=str))['secs']: return False,'secret in egress args'
            if st['taint'] and not (askfn and askfn(tool,args)): return False,'egress blocked after untrusted content'
        hits.append(now)#only allowed calls count toward rate
        return True,'ok'
    def check(tool,args):#vet+log
        ok,why=vet(tool,args)
        #safe={k:scantxt(str(v)[:500])['']
        safe={k:scantxt(str(v)[:300])['out'] for k,v in args.items()}#secrets should NEVER EVER hit log!!!!!
        logev(lp,{'t':'call','tool':tool,'ok':ok,'why':why,'args':safe})
        return ok,why
    def post(tool,res):#after call, scan output, taint, redact
        cfg=tl.get(tool,{})
        txt=res if isinstance(res,str) else json.dumps(res,default=str)
        r=scantxt(txt)
        flags=r['inj']+(['hidden'] if r['hid'] else [])+['secret:'+s for s in r['secs']]
        if cfg.get('taints') or r['inj'] or r['hid']: st['taint']=True
        if flags: logev(lp,{'t':'output','tool':tool,'flags':flags})
        if r['inj'] and pol.get('onrisk','block')=='block': return '[agntwall] output blocked: '+','.join(r['inj'])
        if not isinstance(res,str) and not flags: return res#stringturn
        if r['inj']: return '<untrusted flags='+','.join(flags)+'>'+r['out']+'</untrusted>'
        return r['out']
    def wrap(tool):
        def deco(fn):
            sig=inspect.signature(fn)
            @functools.wraps(fn)
            def inner(*a,**k):
                bd=sig.bind(*a,**k); bd.apply_defaults()
                ok,why=check(tool,dict(bd.arguments))
                if not ok: return '[agntwall] blocked: '+why#string not exception, agent sees nd move on
                return post(tool,fn(*a,**k))
            return inner
        return deco
    def reset(): st['taint']=False
    return SimpleNamespace(wrap=wrap,check=check,post=post,reset=reset,st=st)
#1.7 - ready made tools wrapped
def runcmd(cmd):#shell=False always
    r=subprocess.run(shlex.split(cmd),capture_output=True,text=True,timeout=20)
    return (r.stdout+r.stderr)[:20000]
def readfle(path):
    with open(path,errors='replace') as f: return f.read(200000)
#https://stackoverflow.com/questions/110498/is-there-an-easy-way-to-request-a-url-in-python-and-not-follow-redirects - the classic q, redirects = ssrf bypass (allowlisted host 302s to 169.254.169.254)
class nord(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**k): return None
def geturl(url):
    op=urllib.request.build_opener(nord)
    try:
        with op.open(url,timeout=15) as r: return r.read(200000).decode(r.headers.get_content_charset() or 'utf-8','replace')
    except urllib.error.HTTPError as e:
        if 300<=e.code<400: return '[agntwall] redirect refused'
        return 'http error '+str(e.code)










#1.8 NEW - http mode now, localhost setup here
#https://gist.github.com/nitaku/10d0662536f37a087e1b - minimal json http server, py3 comment: headers.get('content-length') + rfile.read(length) ||||||| #https://gist.github.com/bradmontgomery/2219997 - do_POST + Content-Length pattern


def serve(polfile,port):
    w=mkwall(json.load(open(polfile)))
    class hnd(BaseHTTPRequestHandler):
        def reply(self,code,obj):
            b=json.dumps(obj).encode()
            self.send_response(code); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(b))); self.end_headers()
            self.wfile.write(b)
        def do_POST(self):#name fixed by the stdlib, cant compress it
            n=int(self.headers.get('Content-Length',0))
            if n>1000000: return self.reply(413,{'err':'too large'})
            try: d=json.loads(self.rfile.read(n))
            except ValueError: return self.reply(400,{'err':'bad json'})
            if self.path=='/check':
                ok,why=w.check(d.get('tool',''),d.get('args',{}))
                return self.reply(200,{'ok':ok,'why':why})
            if self.path=='/scan': return self.reply(200,{'out':w.post(d.get('tool',''),d.get('text',''))})
            if self.path=='/reset':
                w.reset()
                return self.reply(200,{'ok':True})
            return self.reply(404,{'err':'not found'})
    HTTPServer(('127.0.0.1',port),hnd).serve_forever()#localhost only
#1.9 - cli
def main(av):
    use='usage:\n  agntwall.py scan <file|->\n  agntwall.py check <policy.json> <tool> <argsjson>\n  agntwall.py verify <logfile>\n  agntwall.py serve <policy.json> <port>'
    if len(av)<3:
        print(use)
        return 2
    c=av[1]
    if c=='scan':
        txt=sys.stdin.read() if av[2]=='-' else open(av[2],errors='replace').read()
        r=scantxt(txt)
        print(json.dumps({k:r[k] for k in ('inj','hid','secs')}))
        return 1 if r['inj'] or r['hid'] else 0
    if c=='verify':
        bad=verifylog(av[2])
        print('ok' if not bad else 'tampered at line '+str(bad))
        return 1 if bad else 0
    if c=='check' and len(av)==5:
        ok,why=mkwall(json.load(open(av[2]))).check(av[3],json.loads(av[4]))
        print(json.dumps({'ok':ok,'why':why}))
        return 0 if ok else 1
    if c=='serve' and len(av)==4:
        serve(av[2],int(av[3]))
        return 0
    print(use)
    return 2
if __name__=='__main__': sys.exit(main(sys.argv))
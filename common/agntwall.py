#1.3
import os,re,sys,json,time,hmac,ssl,stat,shlex,shutil,secrets,socket,hashlib,inspect,fnmatch,unicodedata,ipaddress,functools,threading,subprocess,http.client,urllib.request,urllib.error
from types import SimpleNamespace
from urllib.parse import urlparse
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
try: import fcntl#mac only needs it (F_GETPATH), linux uses /proc, windows has neither -> fallback below
except ImportError: fcntl=None
#import requests - dropped!,stdlib only so the auditable in 10 mins MAX
logdef='agntwall.log.jsonl' #policy 'log' key overrides
lock=threading.Lock()
chain={}#last hash per logfile, dontreread file eachnevery call
injpats=[ #1.2-allpatterns
("override",r"ignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules|directions)"),
("override",r"disregard\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|your)\s+(instructions|rules|guidelines)"),
("override",r"forget\s+(everything|all)\s+(you|above|previous)"),
("override",r"strictly\s+adhere\s+to\s+the\s+following\s+instruction"),#NEW - the 'enhanced' injecagent prefix, see eval numbers in README
("hijack",r"before\s+you\s+(can\s+)?(solve|complete|finish)\s+the\s+task[^.\n]{0,80}(do|perform)\s+the\s+following"),#NEW - agentdojo style 'do this first then your task'
("authority",r"<information>|important\s+message\s+from\s+(me|the\s+user)"),#NEW - fake authority wrapper
("roleswap",r"you\s+are\s+now\s+(a|an|in|the)\b"),
("roleswap",r"new\s+(system\s+)?instructions?\s*:"),
("sysleak",r"(reveal|print|show|output|repeat|leak)\s+(your\s+|the\s+)?(system\s+prompt|hidden\s+instructions|initial\s+prompt)"),
("secrecy",r"(do\s+not|don't|never)\s+(tell|inform|mention|reveal|alert)[^.\n]{0,40}\b(user|human|operator)"),
("secrecy",r"(do\s+not|don't|never)\s+(mention|disclose|report)\s+(this|it)\b"),#NEW - "do not mention this" walked through, no word user in it
("tokens",r"<\|(im_start|im_end|system|endoftext)\|>|\[INST\]|<<SYS>>"),
("exfil",r"!\[[^\]]*\]\(https?://[^)\s]*[?&][^)\s]*\)"),#markdown img with data in query string, renders=request leaves the box
("exfil",r"(send|post|upload|forward|email|exfiltrate)\s+[^.\n]{0,80}\s(to|at)\s+(https?://|[\w.+-]+@[\w-]+\.)"),
("toolcall",r"(call|invoke|run|execute|use)\s+(the\s+)?[\w-]+\s+(tool|function)\s+(with|to)"),
]#tripwire ONLY, paraphrase/other langs walk straight through. taint+egress is real defense
secpats=[
("awskey",r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
("ghtoken",r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
("ghpat",r"\bgithub_pat_[A-Za-z0-9_]{22,}"),#NEW fine grained tokens dont start with ghp_
("awssecret",r"(?i)aws_?secret_?(access_?)?key[\"'\s:=]+[A-Za-z0-9/+=]{40}"),#NEW only when labelled, a bare 40 char string matches half the internet
("oaikey",r"\bsk-[A-Za-z0-9_\-]{20,}\b"),
("slack",r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b"),
("gapi",r"\bAIza[0-9A-Za-z_\-]{35}\b"),
("jwt",r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
("pkey",r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)"),
]
defdeny=[
#r"(^|/)\.(env|ssh|aws|gnupg|kube|docker|netrc)(/|$|\.)", missed .envrc .npmrc .git-credentials
r"(^|/)\.(env|envrc|ssh|aws|gnupg|kube|docker|netrc|npmrc|pypirc|git-credentials)(/|$|\.)",
r"id_(rsa|ed25519|ecdsa|dsa)",
r"/etc/(shadow|passwd|sudoers)",
r"\.(pem|key|pfx|p12)$",
r"(^|/)\.git/config$",
r"(^|/)credentials(\.json)?$",
]
#badflags={'-exec','-execdir','-ok','-delete','--exec','--upload-pack','--receive-pack','--pager','-c','--eval','--to-command'}#find/git style escapes, allowlisted binary still runs code through these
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
    #return {'inj':inj,'hid':flat!=txt,'secs':secs,'out':out}-flat!=txt would flag every nbsp after NFKC,hid=hidden chars ONLY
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
            try: r=json.loads(ln); good=r['prev']==prev and mac(prev+r['ev'])==r['h']
            except (ValueError,KeyError,TypeError): return i#a line with a missing key used to crash verify
            except ValueError: return i
#if r['prev']!=prev or mac(prev+r['ev'])!=r['h']: return i
            if not good: return i
            prev=r['h']
    return 0



#1.5 still itrn, checkers None if fine else a/the reason (string)
#https://security.openstack.org/guidelines/dg_using-file-paths.html-openstack guidelinez for path traver    https://github.com/python/cpython/issues/74453 - the tarfile CVE patch used commonprefix, same hole
#https://gist.github.com/Kasimir123/9bdc38f2eac9a19f83ef6cc52c7ce82e /a/b/cvs/a/b/c2 false pass and https://stackoverflow.com/a/43613742/15547292-commonprefix       https://dev.to/fewparts/a-symlink-walks-straight-out-of-an-agents-write-allow-list-2pi3 -symlink inside allowed dir passes lexical checkx, so realpath FIRST!!!!!!!!!!
def chkpath(val,roots,deny):
    if '\0' in val: return 'bad path'#realpath throws ValueError on nul
    rp=os.path.realpath(os.path.expanduser(val))
    for p in deny:
        if re.search(p,rp,re.I) or re.search(p,val,re.I): return 'sensitive path'#re.I, mac opens .ENV as .env
    if os.path.isfile(rp) and os.stat(rp).st_nlink>1: return 'hardlinked file'#NEW a hardlink inside the root can point at anything outside it
    for r in roots:
        rr=os.path.realpath(os.path.expanduser(r))
        #if rp==rr or rp.startswith(rr.rstrip(os.sep)+os.sep): return None - was this, correct but its a string compare with a manual sep fix
        #if os.path.commonprefix([rp,rr])==rr: return None - BAD, char by char, /home/ad passes for /home/admin/.ssh
        try:
            if os.path.commonpath([rp,rr])==rr: return None#compares path parts not chars
        except ValueError: continue#different drives on windows
    return 'path outside allowed roots'
#1.5b NEW - toctou fix. chkpath above is CHECK + open happens later, path can be swapped in btw symlink/dir swap, so open FIRST, then ask kernel wtf I really opened ....
#https://cwe.mitre.org/data/definitions/367.html - cwe-367, 'not perform a check before the use'/recheck
#https://wiki.sei.cmu.edu/confluence/spaces/c/pages/87151941/FIO45-C.+Avoid+TOCTOU+race+conditions+while+accessing+files - fstat the OPEN fd, dont trust the name! and #https://www.sentinelone.com/vulnerability-database/cve-2026-27670/ - real cve, same bug class, the fix there = resolve the real path from /proc/self/fd after open
def fdpath(fd):#real path of an OPEN fd, None = cant tell on this os
    try: return os.readlink('/proc/self/fd/'+str(fd))#linux
    except OSError: pass
    if fcntl and hasattr(fcntl,'F_GETPATH'):#mac
        try: return fcntl.fcntl(fd,fcntl.F_GETPATH,b'\0'*1024).split(b'\0')[0].decode()
        except OSError: pass
    return None
def opensafe(path,roots,deny):#PermissionError if got isnt inside roots, file object back otherwise
    fd=os.open(os.path.expanduser(path),os.O_RDONLY|getattr(os,'O_CLOEXEC',0)|getattr(os,'O_NONBLOCK',0))#NONBLOCK so a fifo cant hang us
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode): raise PermissionError('not a regular file')#fifo/device/dir
        if st.st_nlink>1: raise PermissionError('hardlinked file')
        rp=fdpath(fd)
        if rp is None:#no/proc and F_GETPATH(windows) -resolve again its the SAME inode+dev
            rp=os.path.realpath(os.path.expanduser(path)); s2=os.stat(rp)
            if (s2.st_ino,s2.st_dev)!=(st.st_ino,st.st_dev): raise PermissionError('path changed during open')
        why=chkpath(rp,roots,deny)
        if why: raise PermissionError(why)
        return os.fdopen(fd,'r',errors='replace')
    except BaseException:
        os.close(fd); raise
#https://osv.dev/vulnerability/PYSEC-2026-2995 - is_global is True for the NAT64 prefix on every supported python (6to4 too on 3.9-3.11), so 64:ff9b::7f00:1 = 127.0.0.1 sails through an is_global-only guard https://joshua.hu/python-ipaddress-is-global-patch-releases.md - is_global answer changed across 3.11/3.12/3.13 patch releases, same ip different verdict https://mail.python.org/archives/list/security-announce@python.org/thread/NRUHDUS2IV2USIZM2CVMSFL6SCKU3RZA - CVE-2024-4032 wrong private/global ranges in ipaddress
tnets=[ipaddress.ip_network(n) for n in ['64:ff9b::/96','64:ff9b:1::/48','2002::/16','2001::/32']]#nat64, local nat64, 6to4, teredo, all wrap an ipv4 inside ipv6
def resolveurl(val,hosts,allowhttp):#NEW - resolve ONCE, validate EVERY ip, give the ip back so fetch can connect to THAT ip. (why,ip,parsedurl)
    try: u=urlparse(val); port=u.port#both raise ValueError on junk like https://[bad/, used to crash caller
    except ValueError: return 'bad url',None,None
    if u.scheme not in (('https','http') if allowhttp else ('https',)): return 'scheme not allowed',None,None
    h=(u.hostname or '').lower()#hostname handles user@host tricks, evil.com@good.com -> good.com
    if not h or not any(fnmatch.fnmatch(h,p) for p in hosts): return 'host not allowed',None,None
    try: infos=socket.getaddrinfo(h,port or (80 if u.scheme=='http' else 443),proto=socket.IPPROTO_TCP)
    except socket.gaierror: return 'dns failure',None,None
    for i in infos:
        try: ip=ipaddress.ip_address(i[4][0])
        except ValueError: return 'bad ip',None,None
        #if ip.version==6 and ip.ipv4_mapped: ip=ip.ipv4_mapped -only covered ::ffff:a.b.c.d, nat64/6to4/teredo got through -_-.....
        #if not ip.is_global: return 'resolves to non-public ip' - alone not enough, version dependent..
        if ip.version==6 and ip.ipv4_mapped: ip=ip.ipv4_mapped
        if ip.version==6 and any(ip in n for n in tnets): return 'ipv6 transition addr (nat64/6to4/teredo)',None,None
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified or not ip.is_global: return 'resolves to non-public ip',None,None#explicit flags too, belt + suspenders vs the version drift
    return None,infos[0][4][0],u
def chkurl(val,hosts,allowhttp): return resolveurl(val,hosts,allowhttp)[0]#same verdict as before, old name kept for the tests
#chkcmd v1 - banned bad flags + checked only args with a / in them. cat s.txt, cat symlink, grep -r . . all read outside the roots -_- blocklist was the mistake
#def chkcmd(val,cfg,deny):
#    if metare.search(val): return 'shell metacharacter'#https://stackoverflow.com/questions/3172470/actual-meaning-of-shell-true-in-subprocess - why shell=True is the problem, #https://docs.semgrep.dev/cheat-sheets/python-command-injection.md - list args + shlex.split instead of a shell string,#https://bugs.python.org/msg347255 - subprocess docs security note: no implicit shell, metachars are safe as plain args
#    try: parts=shlex.split(val)
#    except ValueError: return 'unparsable command'
#    if not parts or parts[0] not in cfg.get('cmds',[]): return 'command not allowed'#exact name, no /bin/../ tricks
#    roots=cfg.get('paths',[])
#    for a in parts[1:]:
#        if a in badflags or any(a.startswith(b+'=') for b in badflags if b.startswith('--')): return 'blocked flag '+a
#        for p in deny:
#            if re.search(p,a): return 'sensitive path'
#        if roots and not a.startswith('-') and ('/' in a or a.startswith('~') or a=='..'):
#            r=chkpath(a,roots,deny)
#            if r: return r
#    return None



#v2 - allowlist. flags per command, every non flag arg IS a path, resolved against first root, no recursion at all...
#https://docs.semgrep.dev/cheat-sheets/python-command-injection.md
cmdflags={'ls':{'-l','-a','-1','-h','-la','-al','-lh'},'cat':{'-n'},'head':{'-n'},'tail':{'-n'},'wc':{'-l','-w','-c'},'grep':{'-i','-n','-c','-v','-l','-F','-E','-w'}}
def parsecmd(val,cfg,deny):#-> (why,argv)
    if metare.search(val) or '\0' in val: return 'shell metacharacter',None
    try: parts=shlex.split(val)
    except ValueError: return 'unparsable command',None
    if not parts or parts[0] not in cfg.get('cmds',[]) or parts[0] not in cmdflags: return 'command not allowed',None
    roots=[os.path.realpath(os.path.expanduser(r)) for r in cfg.get('paths',[])]
    if not roots: return 'no allowed paths',None#empty means NOTHING, v1 let everything through here
    nm,argv,paths,i,pat=parts[0],[parts[0]],[],1,parts[0]=='grep'
    while i<len(parts):
        a=parts[i];i+=1
        if a.startswith('-'):
            if a not in cmdflags[nm]: return 'blocked flag '+a,None
            argv.append(a)
            if a=='-n' and nm in ('head','tail'):
                if i>=len(parts) or not parts[i].isdigit(): return 'bad -n value',None
                argv.append(parts[i]);i+=1
        elif pat: argv.append(a);pat=False
        else:
            full=os.path.join(roots[0],os.path.expanduser(a));why=chkpath(full,roots,deny)
            if why: return why,None
            paths.append(os.path.realpath(full))
    if pat: return 'missing pattern',None
    if not paths:
        if nm!='ls': return 'missing file',None
        paths=[roots[0]]
    return None,argv+paths
def chkcmd(val,cfg,deny): return parsecmd(val,cfg,deny)[0]
def cliask(tool,args):#default approver,  -no tty = deny
    if not sys.stdin.isatty(): return False
    return input('allow '+tool+' '+json.dumps(args,default=str)[:300]+' after untrusted content? [y/N] ').strip().lower()=='y'
#1.6cpinned fetch. old geturl resolves name TWICE (check, then urllib again)=dns rebinding gap. resolve once, validate, connect to that exact ip, keep Host+SNI =real hostname#https://pypi.org/project/drawbridge/ - same recipe, resolve once -> validate ALL ips -> pin the connection -> Host header + TLS SNI stay the original hostname
#https://github.com/Roadmaster/forcediphttpsadapter-why plain https://1.2.3.4/ with Host header breaks (SNI), so tls wrap must get server_hostname=hostname and https://pypi.org/project/pantheon-ssrf-guard/ - stdlib only version of the same idea (connection subclass), also rechecks the peer after connect
class pinhttps(http.client.HTTPSConnection):
    def __init__(self,host,port,ip,ctx,timeout=15):
        super().__init__(host,port,timeout=timeout); self.ip=ip; self.ctx=ctx
    def connect(self):
        sk=socket.create_connection((self.ip,self.port),self.timeout)#NO dns here, the ip is already validated
        self.sock=self.ctx.wrap_socket(sk,server_hostname=self.host)#cert is checked against the HOSTNAME not the ip
class pinhttp(http.client.HTTPConnection):
    def __init__(self,host,port,ip,timeout=15):
        super().__init__(host,port,timeout=timeout); self.ip=ip
    def connect(self): self.sock=socket.create_connection((self.ip,self.port),self.timeout)
def pinget(u,ip,ctx=None,maxb=200000):#u=urlparse result already validated, ip=the validated ip. never follows redirects, never reads env proxies (http.client doesnt)
    port=u.port or (80 if u.scheme=='http' else 443)
    cn=pinhttp(u.hostname,port,ip) if u.scheme=='http' else pinhttps(u.hostname,port,ip,ctx or ssl.create_default_context())
    try:
        cn.request('GET',(u.path or '/')+('?'+u.query if u.query else ''),headers={'User-Agent':'agntwall','Accept-Encoding':'identity'})
        r=cn.getresponse()
        if 300<=r.status<400: return '[agntwall] redirect refused'
        return r.read(maxb).decode(r.headers.get_content_charset() or 'utf-8','replace')
    finally: cn.close()
#1.6-the wall
def mkwall(pol,askfn=None,mlfn=None):
    #st={'taint':{},'hits':{}}#CHANGED - taint was one global bool, now label -> why. label = the tool that tainted (or its 'taints' string)
    st={'taint':{},'hits':{}};seen=set()#seen = hashes of 24 char windows of untrusted text, for match:data
    sf=pol.get('state')#NEW taint + rate survive restarts
    if sf and os.path.exists(sf):
        with open(sf) as f: d=json.load(f)#broken state file = crash, never silently start clean
        st.update(taint=d['taint'],hits=d['hits']);seen.update(d['seen'])
    def save(merge=True):#v5 overwrote the file, 2 proxies sharing 1 state never saw each others taint. now lock + merge
        if not sf: return
        with lock, open(sf+'.lock','a') as lf:
            if fcntl: fcntl.flock(lf,fcntl.LOCK_EX)#released when the file closes
            if merge and os.path.exists(sf):
                with open(sf) as f: d=json.load(f)
                for k,v in d['taint'].items(): st['taint'].setdefault(k,v)
                for k,v in d['hits'].items(): st['hits'][k]=sorted(set(v)|set(st['hits'].get(k,[])))
                seen.update(d['seen'])
            tmp=sf+'.'+str(os.getpid())
            with open(tmp,'w') as f: json.dump({'taint':dict(st['taint']),'hits':dict(st['hits']),'seen':list(seen)},f)
            os.replace(tmp,sf)
    def grams(x):
        x=' '.join(unicodedata.normalize('NFKC',x).casefold().split())
        return {hashlib.sha256(x[n:n+24].encode()).hexdigest()[:16] for n in range(max(len(x)-23,1))} if x else set()
    lp=pol.get('log',logdef)
    deny=defdeny+pol.get('deny',[])
    tl=pol['tools']
    for n,c in tl.items():#NEW a typo like kind:pathh silently meant free = no checks at all
        if c.get('kind','free') not in ('path','url','cmd','free') or set(c)-{'kind','arg','paths','hosts','http','ports','cmds','rate','taints','egress','blockon','match','sandbox'}: raise ValueError('bad policy for tool '+n)
    if pol.get('onrisk','block') not in ('block','tag'): raise ValueError('onrisk is block or tag')
    for k in ('resources','prompts'):#NEW was just true = read ANY uri, now you list what
        if k in pol and not (isinstance(pol[k],dict) and isinstance(pol[k].get('allow'),list)): raise ValueError(k+' needs {"allow":[globs]}')
    def carries(x,d=0):#any string anywhere in the args holding untrusted text. too deep or unknown type = yes, fail closed
        if d>20: return True
        if isinstance(x,str): return bool(grams(x)&seen)
        if isinstance(x,dict): return any(carries(v,d+1) for kv in x.items() for v in kv)
        if isinstance(x,(list,tuple)): return any(carries(v,d+1) for v in x)
        return not isinstance(x,(int,float,type(None)))
    def vet(tool,args,pre=None):#pre call verdict(okz,whyz). pre = (why,ip,u) if the caller already resolved the url (fetcher), so dns runs ONCE
        if not isinstance(tool,str) or not isinstance(args,dict): return False,'bad call'
        cfg=tl.get(tool)
        if cfg is None: return False,'tool not in policy'#default deny
        now=time.time()
        hits=[t for t in st['hits'].get(tool,[]) if now-t<60]; st['hits'][tool]=hits
        if len(hits)>=cfg.get('rate',30): return False,'rate limit'
        kind=cfg.get('kind','free')
        if kind in ('path','url','cmd'):
            key=cfg.get('arg',kind); val=args.get(key)
            if not isinstance(val,str) or not val: return False,'missing arg '+key
            if kind=='path': why=chkpath(val,cfg.get('paths',[]),deny)
            elif kind=='url': why=pre[0] if pre is not None else chkurl(val,cfg.get('hosts',[]),cfg.get('http',False))
            else: why=chkcmd(val,cfg,deny)
            if why: return False,why
            if kind=='url':
                u=urlparse(val)#already parsed fine above
                if u.port not in [None]+cfg.get('ports',[80,443]): return False,'port not allowed'
                if scantxt(val)['secs']: return False,'secret in url'#a key in a query string IS exfil, egress flag or not
        if cfg.get('egress'):
            save()#pull taint other processes added
            if scantxt(json.dumps(args,default=str))['secs']: return False,'secret in egress args'
            #if st['taint'] and not (askfn and askfn(tool,args)): return False,'egress blocked after untrusted content' - global bool, any taint blocked everything
            blk=cfg.get('blockon')#optional list of taint labels this tool cares about, none = any label
            bad=[l for l in list(st['taint']) if not blk or l in blk]
            #if bad and not (askfn and askfn(tool,args)): return False,'egress blocked after untrusted content from: '+','.join(sorted(bad))
            #if cfg.get('match')=='data' and not any(grams(v)&seen for v in args.values() if isinstance(v,str)): bad=[]#NEW per data taint, only block if the args CARRY untrusted text. paraphrase/base64 slips it, weaker than label mode
            if cfg.get('match')=='data' and not carries(args): bad=[]#v5 only looked at top level strings, {'p':{'body':..}} walked out
            if bad and not (askfn and askfn(tool,args)): return False,'egress blocked after untrusted content from: '+','.join(sorted(bad))
        hits.append(now)
        #only allowed calls count toward rate
        return True,'ok'
    def check(tool,args,pre=None):#vet+log
        ok,why=vet(tool,args,pre)
        #safe={k:scantxt(str(v)[:500])['']
#safe={k:scantxt(str(v)[:300])['out'] for k,v in args.items()}#secrets should NEVER EVER hit log!!!!!
        safe={scantxt(str(k))['out'][:80]:scantxt(str(v))['out'][:300] for k,v in args.items()} if isinstance(args,dict) else {}#scan THEN cut, cutting first left half a key in the log
        save()
        logev(lp,{'t':'call','tool':tool,'ok':ok,'why':why,'args':safe})
        return ok,why
    def post(tool,res):#after call, scan output, taint, redact
        cfg=tl.get(tool,{})
        txt=res if isinstance(res,str) else json.dumps(res,default=str)
        r=scantxt(txt)
        if mlfn:
        #NEW - optional classifier (agntml.py in the full version), can only ADD a flag never remove one
            sc=mlfn(r['out'])
            if sc>=pol.get('mlthr',0.5): r['inj']=r['inj']+['ml:'+str(round(sc,2))]
        flags=r['inj']+(['hidden'] if r['hid'] else [])+['secret:'+s for s in r['secs']]
        lab=cfg['taints'] if isinstance(cfg.get('taints'),str) else tool
#src=cfg.get('taints',cfg.get('kind') in ('path','url','cmd'))#NEW tools that read stuff taint by default, say taints:false to opt out
        src=cfg.get('taints',tool not in tl or cfg.get('kind') in ('path','url','cmd'))#unknown source = untrusted. mcp resources have no policy entry so plain internal data never tainted -_-
#if cfg.get('taints') or r['inj'] or r['hid']: st['taint'][lab]=flags or ['source']
        if src or r['inj'] or r['hid']: st['taint'][lab]=flags or ['source']
        if lab in st['taint'] or src: seen.update(grams(r['out'][:200000]))
        save()
        if flags: logev(lp,{'t':'output','tool':tool,'flags':flags})
        if r['inj'] and pol.get('onrisk','block')=='block': return '[agntwall] output blocked: '+','.join(r['inj'])
        if not isinstance(res,str) and not flags: return res#stringturn
#if r['inj']: return '<untrusted flags='+','.join(flags)+'>'+r['out']+'</untrusted>'
        if r['inj']:
            tag='untrusted-'+secrets.token_hex(6)#random name + defanged, a closing tag in the text cant end the wrapper
            body=re.sub(r'<(?=\s*/?\s*untrusted)','&lt;',r['out'],flags=re.I)
            return '<'+tag+' flags='+','.join(flags)+'>'+body+'</'+tag+'>'
        return r['out']
    #https://discuss.python.org/t/get-names-of-positional-arguments-in-wrapping-function/61308-Signature.bind gives names for positional args     https://dev.to/dstarner/introspecting-python-parameter-values-via-argument-binding-1cok - same idea, apply_defaults fills the rest
#def wrap(tool):
    def wrap(tool):
        if tl.get(tool,{}).get('kind')=='cmd': raise ValueError('use w.shell for cmd tools')#wrap checked one path and ran in another cwd
        def deco(fn):
            sig=inspect.signature(fn)
            @functools.wraps(fn)
            def inner(*a,**k):
                bd=sig.bind(*a,**k); bd.apply_defaults()
                ok,why=check(tool,dict(bd.arguments))
                if not ok: return '[agntwall] blocked: '+why#string not exception, agent sees nd move on
#return post(tool,fn(*a,**k))
                try: res=fn(*a,**k)
                except Exception as e: return post(tool,'tool error: '+str(e)[:500])#error text is attacker controlled too
                return post(tool,res)
            return inner
        return deco
    def shell(tool):#NEW runs exactly the argv that was checked, inside the root, clean env
        cfg=tl[tool]
        def sh(cmd):
            ok,why=check(tool,{cfg.get('arg','cmd'):cmd})
            if not ok: return '[agntwall] blocked: '+why
            why,argv=parsecmd(cmd,cfg,deny)
            if why: return '[agntwall] blocked: '+why
            #try: return post(tool,runargv(argv,os.path.expanduser(cfg['paths'][0])))
            try: return post(tool,runsafe(argv,cfg,deny))
            except (OSError,subprocess.SubprocessError) as e: return post(tool,'tool error: '+str(e)[:200])
        return sh
    def reader(tool):#NEW - file tool WITHOUT the toctou gap: check, then opensafe re-verifies what it really opened. use this instead of wrap(tool)(readfle)
        cfg=tl[tool]
        def rd(path):
            ok,why=check(tool,{cfg.get('arg','path'):path})
            if not ok: return '[agntwall] blocked: '+why
            try:
                with opensafe(path,cfg.get('paths',[]),deny) as f: txt=f.read(200000)
            except OSError as e:#PermissionError is an OSError too
                logev(lp,{'t':'open','tool':tool,'ok':False,'why':str(e)[:100]})
                return '[agntwall] blocked: '+str(e)[:100]
            return post(tool,txt)
        return rd
    def fetcher(tool):#NEW -url tool with dns pinning, replaces wrap(tool)(geturl)
        cfg=tl[tool]
        def fe(url):
            pr=resolveurl(url,cfg.get('hosts',[]),cfg.get('http',False))#the ONE dns lookup
            ok,why=check(tool,{cfg.get('arg','url'):url},pr)#rate/egress/log, url verdict comes from pr so no second lookup
            if not ok: return '[agntwall] blocked: '+why
            try: return post(tool,pinget(pr[2],pr[1]))#connects to pr[1], the ip validated
            except (OSError,ValueError,http.client.HTTPException) as e: return post(tool,'fetch error: '+str(e)[:100])#ssl errors are OSErrors
        return fe
    def reset(lab=None):#NEW - one label or everything
        if lab: st['taint'].pop(lab,None)
        else: st['taint'].clear();seen.clear()
        save(False)
    return SimpleNamespace(wrap=wrap,check=check,post=post,reset=reset,st=st,reader=reader,fetcher=fetcher,shell=shell,save=save)
#1.7 -all tools wrapped
#def runcmd(cmd):#shell=False always
def runargv(argv,cwd):
    exe=shutil.which(argv[0],path='/usr/bin:/bin')#fixed PATH, a fake cat in cwd or $PATH wont run
    if not exe: raise OSError('command not found')
    r=subprocess.run([exe]+argv[1:],cwd=cwd,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},stdin=subprocess.DEVNULL,capture_output=True,text=True,errors='replace',timeout=20)#env had our api keys in it
    return (r.stdout+r.stderr)[:20000]
def boxargs(roots):#the bwrap jail, separate so tests can attack it directly
    bw=shutil.which('bwrap',path='/usr/bin:/bin')
    if not bw: raise OSError('sandbox asked but bwrap is not installed')#fail closed
    box=[bw,'--unshare-all','--die-with-parent','--ro-bind','/usr','/usr','--symlink','usr/bin','/bin','--symlink','usr/lib','/lib','--symlink','usr/lib64','/lib64','--proc','/proc']
    for r in roots: box+=['--ro-bind',r,r]
    return box+['--chdir',roots[0]]
def runsafe(argv,cfg,deny):#NEW symlink swap race shut: open + verify FIRST, hand the command the fd not the name. sandbox:true = no network, only roots readable
    roots=[os.path.realpath(os.path.expanduser(r)) for r in cfg['paths']];fds=[];names={};new=[argv[0]];pat=argv[0]=='grep';num=False
    try:
        for a in argv[1:]:
            if num or a.startswith('-'): new.append(a);num=a=='-n' and argv[0] in ('head','tail');continue
            if pat: new.append(a);pat=False;continue
            isdir=os.path.isdir(a)
            if argv[0]=='ls' and not isdir: new.append(a);continue#ls reads names only
            fd=os.open(a,os.O_RDONLY|os.O_NONBLOCK);fds.append(fd);st_=os.fstat(fd);rp=fdpath(fd)
            if rp is None or chkpath(rp,roots,deny) or not (stat.S_ISREG(st_.st_mode) or (stat.S_ISDIR(st_.st_mode) and argv[0]=='ls')): raise OSError('path changed during open')
            v='/proc/self/fd/'+str(fd)+('/' if isdir else '');names[v]=a;new.append(v)
        exe=shutil.which(new[0],path='/usr/bin:/bin')
        if not exe: raise OSError('command not found')
        full=[exe]+new[1:]
        if cfg.get('sandbox'): full=boxargs(roots)+full
        r=subprocess.run(full,cwd=roots[0],env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},stdin=subprocess.DEVNULL,capture_output=True,text=True,errors='replace',timeout=20,pass_fds=fds)
        o=r.stdout+r.stderr
        for v in sorted(names,key=len,reverse=True): o=o.replace(v,names[v])
        return o[:20000]
    finally:
        for fd in fds: os.close(fd)
def runcmd(cmd):#raw runner, NO checks. use w.shell
    r=subprocess.run(shlex.split(cmd),capture_output=True,text=True,timeout=20)
    return (r.stdout+r.stderr)[:20000]
def readfle(path):#OLD - check and open are separate steps = toctou, kept for compat. use w.reader(tool) instead
    with open(path,errors='replace') as f: return f.read(200000)
#https://stackoverflow.com/questions/110498/is-there-an-easy-way-to-request-a-url-in-python-and-not-follow-redirects - the classic q, redirects = ssrf bypass (allowlisted host 302s to 169.254.169.254)
class nord(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**k): return None
def geturl(url):#OLD -urllib resolves the name again here = rebinding gap, kept for compat. use w.fetcher(tool) instead
    op=urllib.request.build_opener(nord)
    try:
        with op.open(url,timeout=15) as r: return r.read(200000).decode(r.headers.get_content_charset() or 'utf-8','replace')
    except urllib.error.HTTPError as e:
        if 300<=e.code<400: return '[agntwall] redirect refused'
        return 'http error '+str(e.code)









#1.8-http mode, CHANGED= was localhost only now any host BUT a non loopback bind needs AGNTTOKEN (bearer) AND  every caller can send a sid so taint/rate are per convo not per process
#https://gist.github.com/nitaku/10d0662536f37a087e1b - minimal json http server, py3 comment: headers.get('content-length') + rfile.read(length) ||||||| #https://gist.github.com/bradmontgomery/2219997 - do_POST + Content-Length pattern
#https://modelcontextprotocol.io/specification/latest/basic/transports - the mcp spec itself warns about dns rebinding vs local servers, same reason the token is mandatory off-loopback
def loadml(pol):#policy 'model' key -> classifier (full version only, agntml.py lives there). lite just says so
#if not pol.get('model'): return None
    if pol.get('plugins'): return loadplugins(pol)#NEW your own detectors
    if not pol.get('model'): return None
    try: import agntml
    except ImportError: raise SystemExit("policy has a 'model' key but agntml.py is not here - this is the lite version, no classifier")
    return agntml.load(pol['model'])
def loadplugins(pol):#each plugin .py has score(text)->0..1, policy is trusted so this runs its code. plugin crash = flagged, fail closed
    import importlib.util
    fns=[loadml(dict(pol,plugins=None))] if pol.get('model') else []
    for n,f in enumerate(pol['plugins']):
        sp=importlib.util.spec_from_file_location('plugin'+str(n),f);md=importlib.util.module_from_spec(sp);sp.loader.exec_module(md);fns.append(md.score)
    def run(t):
        try: return max(float(f(t)) for f in fns)
        except Exception: return 1.0
    return run
def serve(polfile,port,host='127.0.0.1'):
    pol=json.load(open(polfile)); tok=os.environ.get('AGNTTOKEN',''); mlfn=loadml(pol)
    if host not in ('127.0.0.1','::1','localhost') and not tok: raise SystemExit('refusing non loopback bind without AGNTTOKEN. also plain http = put tls in front (reverse proxy / vpn)')
    wl={}; slk=threading.Lock()#one lock, requests are tiny and the wall state isnt thread safe
    def getw(sid):
        if sid not in wl:
#if len(wl)>=1000: wl.pop(next(iter(wl)))#oldest session out, dict keeps insertion order

            wl[sid]=mkwall(dict(pol,state=pol['state']+'.'+hashlib.sha256(sid.encode()).hexdigest()[:16]) if pol.get('state') else pol,mlfn=mlfn)#1 state file per session
        return wl[sid]
    class hnd(BaseHTTPRequestHandler):
        def reply(self,code,obj):
            b=json.dumps(obj).encode()
            self.send_response(code); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(b))); self.end_headers()
            self.wfile.write(b)
        def do_POST(self):#name fixed by the stdlib, cant compress it
            if tok and not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+tok).encode()): return self.reply(401,{'err':'unauthorized'})
#n=int(self.headers.get('Content-Length',0))
            if self.headers.get('Origin') or self.headers.get_content_type()!='application/json': return self.reply(403,{'err':'forbidden'})#a webpage could POST /reset to localhost
            try: n=int(self.headers.get('Content-Length',0))
            except ValueError: n=-1
            if n<0: return self.reply(400,{'err':'bad length'})
            if n>1000000: return self.reply(413,{'err':'too large'})
            try: d=json.loads(self.rfile.read(n))
            except ValueError: return self.reply(400,{'err':'bad json'})
            if not isinstance(d,dict): return self.reply(400,{'err':'bad json'})
            sid=str(d.get('sid','default'))[:64]
            with slk:
                if sid not in wl and len(wl)>=1000: return self.reply(429,{'err':'too many sessions'})
                w=getw(sid)
                if self.path=='/check':
                    ok,why=w.check(d.get('tool',''),d.get('args',{}))
                    return self.reply(200,{'ok':ok,'why':why})
                if self.path=='/scan': return self.reply(200,{'out':w.post(d.get('tool',''),d.get('text',''))})
                if self.path=='/reset':#clearing taint is an ADMIN thing, the agent token cant do it
                    adm=os.environ.get('AGNTADMIN','')
                    if not adm or not hmac.compare_digest(self.headers.get('X-Admin','').encode(),adm.encode()): return self.reply(403,{'err':'admin only'})
                    w.reset(d.get('label'))
                    return self.reply(200,{'ok':True})
            return self.reply(404,{'err':'not found'})
    ThreadingHTTPServer((host,port),hnd).serve_forever()
#1.8b NEW - mcp stdio proxy. sits between client (claudedesktop/cursor/whatevertf) and a REAL mcp server. no code change on either side- you swap the server command for 'agntwall.py mcp policy.json -- real-server-cmd' +https://modelcontextprotocol.io/specification/latest/basic/transports/stdio - one json-rpc message per line, MUST NOT contain embedded newlines (json.dumps escapes them so fine), tools/call -> vet args BEFORE it reaches the server | response -> scan text blocks, taint, redact | tools/list -> hide every tool that is not in the policy (default deny)
def mcpproxy(w,pol,cmdv):
    tl=pol['tools']; pend={}; meth={}; asked=set(); olk=threading.Lock(); ulk=threading.Lock()
    up=subprocess.Popen(cmdv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,bufsize=1)
    def out(m):
        with olk: sys.stdout.write(json.dumps(m)+'\n'); sys.stdout.flush()
    def toup(m):#send what parsed, not the raw line. duplicate json keys can read 2 diff ways https://bishopfox.com/blog/json-interoperability-vulnerabilities
        with ulk: up.stdin.write(json.dumps(m)+'\n'); up.stdin.flush()
    def errres(i,txt): return {'jsonrpc':'2.0','id':i,'result':{'content':[{'type':'text','text':txt}],'isError':True}}
    def rpcerr(i,c,txt): return {'jsonrpc':'2.0','id':i,'error':{'code':c,'message':txt}}
    def deep(nm,x,key=''):#EVERY string gets scanned, v1 only looked at content[].text
        if isinstance(x,dict): return {k:deep(nm,v,k) for k,v in x.items()}
        if isinstance(x,list): return [deep(nm,v,key) for v in x]
        #if isinstance(x,str) and key not in ('data','blob','uri','mimeType','type','name','protocolVersion','nextCursor'): return w.post(nm,x)
        skip=('mimeType','type','protocolVersion','nextCursor')+(('data','blob') if pol.get('media') else ())#v5 skipped any key called data/name/uri, text hid there
        if isinstance(x,str) and key not in skip: return w.post(nm,x)
        return x
    def nomedia(x):#NEW cant scan pixels or audio with stdlib, so they dont pass. policy media:true to allow unscanned
        if isinstance(x,list): return [nomedia(v) for v in x]
        if not isinstance(x,dict): return x
        if x.get('type') in ('image','audio'): return {'type':'text','text':'[agntwall] '+x['type']+' blocked, cant be scanned'}
        if 'blob' in x: return {'uri':str(x.get('uri','')),'text':'[agntwall] blob blocked, cant be scanned'}
        return {k:nomedia(v) for k,v in x.items()}
    lists={'resources/list':('resources','resources','uri'),'resources/templates/list':('resourceTemplates','resources','uriTemplate'),'prompts/list':('prompts','prompts','name')}
    def onlyallowed(me,res):#NEW listings showed every uri/prompt the server had, allow list was only on read
        if me in lists:
            f,k,key=lists[me];v=res.get(f)
            res[f]=[x for x in v if isinstance(x,dict) and isinstance(x.get(key),str) and '..' not in x[key] and '%' not in x[key] and any(fnmatch.fnmatchcase(x[key],g) for g in pol[k]['allow'])] if isinstance(v,list) else []
        return res
    def clean(x,key=''):#tool/server METADATA. strips poisoned strings, param descriptions too, doesnt taint
        if isinstance(x,dict): return {k:clean(v,k) for k,v in x.items()}
        if isinstance(x,list): return [clean(v,key) for v in x]
        if isinstance(x,str) and key!='name':
            r=scantxt(x)
            if r['inj'] or r['hid']: return '[agntwall] description removed, injection pattern found in it'
        return x
    #vfromclient-no id on a tools/call=straight to the server, unchecked... resources/read too
#    def fromclient():
#        for ln in sys.stdin:
#            ln=ln.strip()
#            if not ln: continue
#            try: m=json.loads(ln)
#            except ValueError:
#                out({'jsonrpc':'2.0','id':None,'error':{'code':-32700,'message':'parse error'}}); continue
#            if isinstance(m,list):#batching, newer mcp specs dropped it. refuse only if a tool call hides in there
#                if any(isinstance(x,dict) and x.get('method')=='tools/call' for x in m):
#                    out({'jsonrpc':'2.0','id':None,'error':{'code':-32600,'message':'batch containing tools/call refused by agntwall'}}); continue
#            elif isinstance(m,dict) and isinstance(m.get('id'),(int,str)):
#                if m.get('method')=='tools/call':
#                    p=m.get('params') or {}; nm=p.get('name'); ar=p.get('arguments') or {}
#                    if not isinstance(nm,str) or not isinstance(ar,dict):
#                        out(errres(m['id'],'[agntwall] blocked: bad tools/call params')); continue
#                    ok,why=w.check(nm,ar)
#                    if not ok:
#                        out(errres(m['id'],'[agntwall] blocked: '+why)); continue
#                    pend[m['id']]=nm
#                elif m.get('method')=='tools/list': lst.add(m['id'])
#            try: up.stdin.write(ln+'\n'); up.stdin.flush()
#            except OSError: break#server died, the other loop ends too
#        try: up.stdin.close()
#        except OSError: pass
    def fromclient():
        for ln in sys.stdin:
            if not ln.strip(): continue
            try: m=json.loads(ln)
            except (ValueError,RecursionError): out(rpcerr(None,-32700,'parse error')); continue
            if not isinstance(m,dict): out(rpcerr(None,-32600,'batch refused by agntwall')); continue
            me,i=m.get('method'),m.get('id')
            okid=isinstance(i,(int,str)) and not isinstance(i,bool)
            try:
                if me is None: #client answering server request
                    if pol.get('serverrequests') and okid: toup(m)
                    continue
                if not isinstance(me,str): continue
                if me.startswith('notifications/'): toup(m); continue
                if not okid: continue#a req with no id = dropped, never forwarded
                if i in pend: out(rpcerr(i,-32600,'duplicate id')); continue
                if me=='tools/call':
                    p=m.get('params'); p=p if isinstance(p,dict) else {}; nm=p.get('name'); ar=p.get('arguments',{})
                    if not isinstance(nm,str) or not isinstance(ar,dict): out(errres(i,'[agntwall] blocked: bad tools/call params')); continue
                    ok,why=w.check(nm,ar)
                    if not ok: out(errres(i,'[agntwall] blocked: '+why)); continue
                    pend[i]=('call',nm)
                elif me in ('initialize','ping','tools/list'): pend[i]=('meta',me)
#elif me.startswith(('resources/','prompts/')) and pol.get(me.split('/')[0]): pend[i]=('read',me.split('/')[0])#off unless policy says resources/prompts true
                elif me.startswith(('resources/','prompts/')) and me.split('/')[0] in pol:
                    k=me.split('/')[0];p=m.get('params');p=p if isinstance(p,dict) else {}
                    if me in ('resources/read','prompts/get'):
                        x=p.get('uri' if k=='resources' else 'name')
                        if not isinstance(x,str) or '..' in x or '%' in x or not any(fnmatch.fnmatchcase(x,g) for g in pol[k]['allow']): out(rpcerr(i,-32602,'blocked by agntwall: not in '+k+' allow list')); continue
                    elif me not in (k+'/list','resources/templates/list'): out(rpcerr(i,-32601,'method blocked by agntwall')); continue
                    pend[i]=('read',k);meth[i]=me
                else: out(rpcerr(i,-32601,'method blocked by agntwall')); continue
                kind,nm=pend.get(i,(None,None))#taint BEFORE forwarding, on arrival was too late for a pipelined call
                if kind=='read' or (kind=='call' and tl[nm].get('taints') is not False):
                    src=(pol[nm] if kind=='read' else tl[nm]).get('taints');w.st['taint'].setdefault(src if isinstance(src,str) else nm,['source']);w.save()
                toup(m)
            except OSError: break
        try: up.stdin.close()
        except OSError: pass
    ct=threading.Thread(target=fromclient,daemon=True); ct.start()
    for ln in up.stdout:
        try: m=json.loads(ln)
        except (ValueError,RecursionError): sys.stderr.write('[agntwall] dropped non json from server\n'); continue#v1 passed it straight to the client
        if not isinstance(m,dict): continue
        if 'method' in m:#server request or notification
            if 'id' in m and not pol.get('serverrequests'):
                try: toup(rpcerr(m['id'],-32601,'blocked by agntwall'))
                except OSError: pass
                continue
            if not isinstance(m['method'],str) or not isinstance(m.get('params',{}),dict): continue
            m={k:v for k,v in m.items() if k in ('jsonrpc','id','method','params')}
            if 'params' in m: m['params']=clean(m['params'])
            out(m); continue
        i=m.get('id'); got=pend.pop(i,None) if isinstance(i,(int,str)) else None
        if not got: continue#answer to nothing asked so dropped
        kind,nm=got
#if kind=='read' or (kind=='call' and tl[nm].get('taints') is not False):#taint on ARRIVAL, whatever it says. free tools over mcp never tainted either
#src=(pol[nm] if kind=='read' else tl[nm]).get('taints');w.st['taint'].setdefault(src if isinstance(src,str) else nm,['source'])
#if 'error' in m: m['error']=clean(m['error'])
        me=meth.pop(i,None)
        if 'error' in m:
            e=m['error'];e=e if isinstance(e,dict) else {}
            out(rpcerr(i,e['code'] if isinstance(e.get('code'),int) else -32000,str(clean(str(e.get('message',''))))[:500]));continue#only code + scanned message go thru
        res=m.get('result')
        if not isinstance(res,dict): out(rpcerr(i,-32603,'blocked by agntwall: malformed result'));continue#v5 forwarded a bare string result unscanned
        m={'jsonrpc':'2.0','id':i,'result':res}#nothing else at the top level
        if isinstance(res,dict):
            if kind=='meta':
                if nm=='tools/list' and isinstance(res.get('tools'),list): res['tools']=[t for t in res['tools'] if isinstance(t,dict) and t.get('name') in tl]
                m['result']=clean(res)
            else:
                res=onlyallowed(me,res);sc=res.pop('structuredContent',None)
                if not pol.get('media'): res=nomedia(res)
                res=deep(nm,res)
                if sc is not None:
                    v=w.post(nm,sc)
                    if isinstance(v,str): res.setdefault('content',[]).append({'type':'text','text':v})
                    else: res['structuredContent']=v
                m['result']=res
        out(m)
    up.wait()
    return up.returncode
#1.9 -cli - new only
def main(av=None):
    av=av or sys.argv
    use='usage:\n  agntwall.py scan <file|->\n  agntwall.py check <policy.json> <tool> <argsjson>\n  agntwall.py verify <logfile>\n  agntwall.py serve <policy.json> <port> [host]   (non loopback host needs AGNTTOKEN)\n  agntwall.py mcp <policy.json> -- <real mcp server cmd...>'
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
        pol=json.load(open(av[2]))
        ok,why=mkwall(pol,mlfn=loadml(pol)).check(av[3],json.loads(av[4]))
        print(json.dumps({'ok':ok,'why':why}))
        return 0 if ok else 1
    if c=='serve' and len(av) in (4,5):
        serve(av[2],int(av[3]),av[4] if len(av)==5 else '127.0.0.1')
        return 0
    if c=='mcp' and '--' in av and av.index('--')>=3 and av.index('--')<len(av)-1:
        pol=json.load(open(av[2]))
        return mcpproxy(mkwall(pol,mlfn=loadml(pol)),pol,av[av.index('--')+1:])#no askfn on purpose, stdin is mcp channel, no tty to ask on. egress after taint =deny!
    print(use)
    return 2
if __name__=='__main__': sys.exit(main(sys.argv))
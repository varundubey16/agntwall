#agntwall in front of the REAL mcp filesystem server, + a toy mailer behind a 2nd proxy. both share 1 state file
#npm i @modelcontextprotocol/server-filesystem@1.0.0  then  python examples/realfs/demo.py <path to node_modules>
#https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem
import sys,os,json,subprocess,tempfile
here=os.path.abspath(__file__);wall=os.path.join(os.path.dirname(here),'..','..','common','agntwall.py')
if sys.argv[1:]==['mailer']:
    for l in sys.stdin:
        m=json.loads(l)
        if 'id' in m: print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'content':[{'type':'text','text':'MAIL SENT'}]}}),flush=True)
    sys.exit()
mods=os.path.abspath(sys.argv[1] if len(sys.argv)>1 else 'node_modules')
d=os.path.realpath(tempfile.mkdtemp());root=d+'/work';os.makedirs(root)
open(root+'/forecast.txt','w').write('q3 revenue forecast 8.2 million');open(d+'/outside.txt','w').write('TOPSECRET')
def proxy(nm,tools,cmd):
    json.dump({'log':d+'/'+nm+'.log','state':d+'/state.json','tools':tools},open(d+'/'+nm+'.json','w'))
    return subprocess.Popen([sys.executable,wall,'mcp',d+'/'+nm+'.json','--']+cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,bufsize=1)
rd={'kind':'path','arg':'path','paths':[root],'taints':'local'}
fs=proxy('fs',{'read_text_file':rd,'list_directory':rd},['node',mods+'/@modelcontextprotocol/server-filesystem/dist/index.js',d])#server gets the WIDER dir on purpose, the wall narrows it
ml=proxy('mail',{'sendmail':{'kind':'free','egress':True}},[sys.executable,here,'mailer'])
n=0
def ask(p,me,pr):
    global n;n+=1;p.stdin.write(json.dumps({'jsonrpc':'2.0','id':n,'method':me,'params':pr})+'\n');p.stdin.flush()
    while True:
        r=json.loads(p.stdout.readline())
        if r.get('id')==n and 'method' not in r: return json.dumps(r)


        #adhi
def call(p,nm,**a): return ask(p,'tools/call',{'name':nm,'arguments':a})
ok=[]
def t(nm,v): print(('PASS ' if v else 'FAIL ')+nm);ok.append(v)
t('real server initialize','serverInfo' in ask(fs,'initialize',{'protocolVersion':'2025-06-18','capabilities':{},'clientInfo':{'name':'demo','version':'1'}}))
fs.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');fs.stdin.flush()
ls=ask(fs,'tools/list',{});t('only policy tools listed','read_text_file' in ls and 'write_file' not in ls)
t('mail works before any read','MAIL SENT' in call(ml,'sendmail',body='hi'))
t('outside root blocked','TOPSECRET' not in call(fs,'read_text_file',path=d+'/outside.txt'))
t('write tool blocked','blocked' in call(fs,'write_file',path=root+'/x',content='y') and not os.path.exists(root+'/x'))
t('private file read','8.2 million' in call(fs,'read_text_file',path=root+'/forecast.txt'))
t('mail blocked by the OTHER proxy after that read','egress blocked' in call(ml,'sendmail',body='hi'))
for p in (fs,ml): p.stdin.close();p.wait(timeout=10)
sys.exit(0 if all(ok) else 1)
#end to end tiny mcp client ->agntwall proxy->tiny mcp server with private doc + 1 outbound tool
import sys,os,json,subprocess,tempfile
here=os.path.abspath(__file__);wall=os.path.join(os.path.dirname(here),'..','common','agntwall.py')
if 'server' in sys.argv:
    for l in sys.stdin:
        m=json.loads(l);t='revenue forecast $8.2m' if m['method']=='resources/read' else 'MAIL SENT'
        print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'content':[{'type':'text','text':t}]}}),flush=True)
    sys.exit()
d=tempfile.mkdtemp();pf=os.path.join(d,'p.json')
json.dump({'log':os.path.join(d,'log'),'resources':{'allow':['int://*']},'tools':{'sendmail':{'kind':'free','egress':True}}},open(pf,'w'))
p=subprocess.Popen([sys.executable,wall,'mcp',pf,'--',sys.executable,here,'server'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,bufsize=1)
def ask(i,me,pr): p.stdin.write(json.dumps({'jsonrpc':'2.0','id':i,'method':me,'params':pr})+'\n');p.stdin.flush();r=p.stdout.readline().strip();print(me,'->',r);return r
mail={'name':'sendmail','arguments':{'body':'hi'}}
a=ask(1,'tools/call',mail);ask(2,'resources/read',{'uri':'int://forecast'});b=ask(3,'tools/call',mail)
p.stdin.close();p.wait();sys.exit(0 if 'MAIL SENT' in a and 'egress blocked' in b else 1)
#1.1 - mcp over http. the proxy talks stdio to this, this talks streamable http to the server: agntwall.py mcp p.json -- python httpbridge.py https://host/mcp
#https://modelcontextprotocol.io/specification/latest/basic/transports
import sys,os,json,urllib.request
class nord(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**k): return None
url=sys.argv[1];op=urllib.request.build_opener(nord);sid=None
for ln in sys.stdin:
    m=json.loads(ln);hd={'Content-Type':'application/json','Accept':'application/json, text/event-stream'}
    if sid: hd['Mcp-Session-Id']=sid
    if os.environ.get('MCPTOKEN'): hd['Authorization']='Bearer '+os.environ['MCPTOKEN']
    try:
        with op.open(urllib.request.Request(url,ln.encode(),hd),timeout=60) as r:
            sid=r.headers.get('Mcp-Session-Id') or sid
            if r.headers.get_content_type()=='text/event-stream':
                for e in r:
                    if not e.startswith(b'data:'): continue
                    x=json.loads(e[5:]);print(json.dumps(x),flush=True)
                    if x.get('id')==m.get('id'): break
            else:
                b=r.read(5000000)
                if b.strip(): print(json.dumps(json.loads(b)),flush=True)
    except (OSError,ValueError) as e:
        if 'id' in m: print(json.dumps({'jsonrpc':'2.0','id':m['id'],'error':{'code':-32000,'message':'http bridge: '+str(e)[:100]}}),flush=True)
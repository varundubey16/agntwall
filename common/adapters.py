
def openaitools(w,tools): #glue for agent frameworks every tool goes thru w.wrap so same checks +taint
#tools={'name':fn}. give it 1 tool_call dict, get the role:tool msg back
    import json
    safe={n:w.wrap(n)(f) for n,f in tools.items()}
    def run(tc):
        nm=tc['function']['name']
        try: out=safe[nm](**json.loads(tc['function']['arguments'] or '{}')) if nm in safe else '[agntwall] blocked: unknown tool'
        except (TypeError,ValueError) as e: out='[agntwall] blocked: bad arguments '+str(e)[:100]
        return {'role':'tool','tool_call_id':tc['id'],'content':str(out)}
    return run
def langchaintools(w,tools):#needs langchain-core
    from langchain_core.tools import StructuredTool
    return [StructuredTool.from_function(w.wrap(n)(f),name=n,description=f.__doc__ or n) for n,f in tools.items()]
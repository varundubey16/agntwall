# agntwall v2.0

Runtime firewall for LLM agents and MCP servers. Default deny.

## Run
```bash
python common/tstwall.py
python dependencyfreever/run.py check common/policy.json shell "{\"cmd\":\"ls\"}"
```

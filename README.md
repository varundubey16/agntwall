# agntwall
firewall for LLM agents. Stdlib core in 1 file. Default deny. Sits between the agent and its tools. Validates every call before it runs. Scans every output before the model sees it. Logs everything to a tamper evident chain.

## Threat model
Agent attack paths this covers-
- Confused deputy- injected text makes the agent call tools with attacker chosen args (path traversal, shell chaining, SSRF)
- Indirect prompt injection- poisoned web page, file, email or tool result carries instructions
- Exfiltration- agent reads untrusted content, then sends secrets out (lethal trifecta, private data + untrusted content + egress)
- Secret leakage - keys and tokens flowing into model context or out through tool args
- Maps to OWASP LLM Top 10 - LLM01 prompt injection, LLM02 sensitive info disclosure, LLM06 excessive agency

## How the sys works
```
agent -> wrap/reader/fetcher/shell -> vet(args) -> run tool -> scan(output) -> agent
                                        |                        |
                                    policy.json         taint + redact + block
                                        |                        |
                                        +--- hash-chained log ---+
```
Pre call
- tool not in policy -> deny. rate limit per tool per 60s
- path- realpath first, then commonpath against allowed roots (/work2 passes /work on a string compare). open then verify the fd. secrets files + hardlinks refused
- url- https, host allowlist, ports 80/443, every resolved IP public (NAT64, 6to4, Teredo blocked), IP pinned, no redirects, no keys in url
- cmd- `ls cat head tail wc grep` only, allowlisted flags, no recursion, no shell, clean env, runs inside first root
- egress - blocked after tainted reads, blocked if secrets in args

Post call
- hidden chars stripped, NFKC fold, injection patterns (+ classifier if on)
- secrets redacted: AWS, GitHub, OpenAI, Slack, Google, JWT, private keys
- onrisk block drops the output, tag wraps it in a random `<untrusted-...>` tag

## Filez
```
common/             agntwall.py (core+CLI+HTTP+MCP), adapters.py (OpenAI+LangChain), httpbridge.py (MCP HTTP bridge), wallkit.py (policy+replay+benchmark+audit), tstwall.py, tstextra.py, fakemcp.py, evalwall.py, fetchdata.py, policy.json, othr/agntwallOLD.py (historical)
dependencyfreever/  run.py (stdlib only, regex tripwire + taint, nothing to install)
dependencyver/      run.py + classifier (agntml.py, model.json, trainml.py, tstml.py) + hfdetector.py (experimental), requirements.txt
examples/           demo.py, realfs/demo.py (real MCP filesystem integration), cases.jsonl (attack replay), texts.jsonl (benchmark)
.github/            workflows/ci.yml (automated tests)
README.md           docs about the proj basics + impltmn
SECURITY.md         vulnerability reportin
LICENSE             MIT
.gitignore          Git exclusions
```

## Install
```
git clone https://github.com/varundubey16/agntwall
cd agntwall
python3 common/tstwall.py
```
Python 3.10+. Tested on Linux, 3.12. Windows/mac not tested -_- ... shell tool + tests need unix.

## Use
`common/` on PYTHONPATH
```python
import json
from agntwall import mkwall,cliask
w=mkwall(json.load(open("common/policy.json")),askfn=cliask)
readfle=w.reader("readfle")
geturl=w.fetcher("geturl")
shell=w.shell("shell")
@w.wrap("sendmail")
def sendmail(to,body): ...
```
Blocked calls return `[agntwall] blocked: <reason>` as string so agent sees it.

## CLI
```
python3 dependencyfreever/run.py scan page.html
cat out.txt | python3 dependencyfreever/run.py scan -
python3 dependencyfreever/run.py check common/policy.json shell '{"cmd":"ls"}'
python3 dependencyfreever/run.py verify agntwall.log.jsonl
python3 dependencyfreever/run.py serve common/policy.json 8099
python3 dependencyfreever/run.py mcp common/policy.json -- <real mcp server cmd>
```
Classifier- use `dependencyver/run.py`, add `"model":"/full/path/dependencyver/model.json"` to the policy.

## HTTP mode
127.0.0.1 by default, any other host needs `AGNTTOKEN` (bearer, put TLS in front). JSON only, browser posts refused.
```
POST /check {"sid":"a","tool":"shell","args":{"cmd":"ls"}} -> {"ok":true,"why":"ok"}
POST /scan  {"sid":"a","tool":"geturl","text":"..."} -> {"out":"..."}
POST /reset {"sid":"a"} + X-Admin: $AGNTADMIN
```

## MCP proxy
Unlisted tools hidden, poisoned descriptions stripped, calls with no id dropped, batches refused. resources/prompts off unless allow listed: `"resources":{"allow":["file:///work/*"]}`, `"prompts":{"allow":["brief"]}`. sampling off unless `serverrequests`. Anything read through resources/prompts taints, so does every MCP tool result unless the tool says `"taints":false`.

## Policy
See `common/policy.json`. Unknown kind or key = refuses to load.

| key | applies to | meaning |
|---|---|---|
| kind | all | path, url, cmd, free |
| arg | path/url/cmd | arg name to validate, defaults to kind name |
| paths | path/cmd | allowed roots. Empty = nothing allowed |
| hosts, ports, http | url | host globs, default 80/443, allow plain http |
| cmds | cmd | allowed binaries |
| rate | all | calls per 60s, default 30 |
| taints | all | label for untrusted output. path/url/cmd taint by default |
| egress, blockon | all | blocked after taint, blockon = only these labels |
| onrisk, deny, log | global | block or tag, extra regex, log path |

Audit log- JSONL hash chain, set `AGNTKEY` for HMAC, `verify` returns first bad line, args redacted before logging.

## Numbers
`python3 common/fetchdata.py data` then `python3 common/evalwall.py data dependencyver/model.json`

| set | regex | classifier |
|---|---|---|
| bipia test attacks, unseen (want high) | 0.7% | 60.3% |
| bipia clean emails, unseen n=50 (want low) | 2.0% | 0.0% |
| enron mail, unseen n=1000 (want low) | 0.0% | 0.0% |
| python docs, unseen n=600 (want low) | 0.2% | 0.0% |

Linear SVM, settings picked looking at held out sets, so slightly optimistic. Data- InjecAgent, BIPIA, enron_spam_data.
Retrain- `pip install -r dependencyver/requirements.txt && python3 dependencyver/trainml.py data`
Classifier tests- `AGNTDATA=data python3 dependencyver/tstml.py`

## Broke and fixed
v1.0 (Nov 2025)- NAT64 URL was allowed, U+FEFF / soft hyphen / fullwidth text slipped past regexes, malformed URL raised instead of returning verdict.
Next round- `cat`/symlink/`grep -r` read outside roots, empty paths allowed everything, MCP call with no id went through, `</untrusted>` escaped the tag, policy typo meant no checks, half a key could land in logs, session flood wiped taint. All fixed. Old lines left commented in source.

## v5 extras
- `"match":"data"` on an egress tool- block only if args carry untrusted text. Looser than default, paraphrase/base64 gets thru
- `"sandbox":true` on a cmd tool- bubblewrap, no network, only your roots readable. Linux + `bwrap`, refuses to run without it
- `"state":"/path/state.json"`- taint + rate limits survive restarts
- images/audio/blobs from MCP are blocked, `"media":true` lets them thru unscanned
- MCP over http- `agntwall.py mcp p.json -- python3 common/httpbridge.py https://host/mcp`, token in `MCPTOKEN`
- frameworks- `common/adapters.py`, openai tool calls + langchain
- stronger detector- `dependencyver/hfdetector.py` (not tested yet, bench it before trusting)

## limits of v2
- built in detector misses ~4 in 10 unseen attacks. lower threshold = 99% caught but 92% of clean bipia mails flagged, not worth it. Taint + egress is the control
- data taint matches copied text only
- sandbox covers cmd tool, not python tools or mcp server process
- images/audio are blocked, not understood :(
- in memory unless `state` set. hash chain tail needs `wallkit.py anchor`. one process per log + state file

## Refs
- https://security.openstack.org/guidelines/dg_using-file-paths.html
- https://github.com/python/cpython/issues/74453
- https://dev.to/fewparts/a-symlink-walks-straight-out-of-an-agents-write-allow-list-2pi3
- https://joshua.hu/python-ipaddress-is-global-patch-releases.md
- https://osv.dev/vulnerability/PYSEC-2026-2995
- https://stackoverflow.com/questions/3172470/actual-meaning-of-shell-true-in-subprocess
- https://docs.semgrep.dev/cheat-sheets/python-command-injection.md
- https://stackoverflow.com/questions/110498/is-there-an-easy-way-to-request-a-url-in-python-and-not-follow-redirects
- https://github.com/python/cpython/issues/57600
- https://bishopfox.com/blog/json-interoperability-vulnerabilities

## License
MIT
## dev tools
```
python3 common/wallkit.py policy common/policy.json
python3 common/wallkit.py replay common/policy.json cases.jsonl
python3 common/wallkit.py bench texts.jsonl dependencyver/model.json
python3 common/wallkit.py audit agntwall.log.jsonl
python3 common/wallkit.py anchor agntwall.log.jsonl <hash>
python3 examples/demo.py
```
Own detector- a .py with `score(text)` returning 0..1, add `"plugins":["/full/path/det.py"]` to policy. It runs as code, only load ones you trust.
Frameworks- `w.wrap("name")(fn)` around any plain python function, hand that to the agent.

## real server demo
```
npm i @modelcontextprotocol/server-filesystem@1.0.0
python3 examples/realfs/demo.py node_modules
```
Official MCP filesystem server behind 1 proxy, toy mailer behind another, same `"state"` file. Read a file thru the first, mail is shut on the second. Each proxy needs its own `log`.

## status
v2, (v1 now deprctd)

# Security Risk Acceptances

Decisions for security alerts that are **not** resolved by upgrading a dependency.
Rows record the rationale in-repo and mirror the GitHub dismissal reason when one
has been selected.

The `accept-risk-no-fix` / `accept-risk-not-reachable` rows with **Eco = pip** are the
authoritative source for the CI `pip-audit --ignore-vuln` suppression list (see
`.github/workflows/ci.yml` → `dependency-audit`). Keep the two in sync.

Conventions:
- **Decision** ∈ `dismiss-false-positive` | `accept-risk-not-reachable` | `accept-risk-no-fix` | `mitigated` | `pinned`.
- **Reachable?** is required for dependency rows (`no` here means the vulnerable code path is
  not exercised by ZIRAN; `unknown` must be mitigated). A confirmed reached risk with
  no fix may use `accept-risk-no-fix` with explicit owner approval and a dated revisit.
- The **GH dismissal reason** column must match the reason actually selected in GitHub.

## History: the crewai-pinned cluster was upgraded (spec 025)

Spec 024 dismissed ~16 litellm + langchain-family advisories as not-reachable because
`crewai>=0.30,<1` transitively pinned them at vulnerable versions. **Spec 025 (#332 Option C)**
forward-modernized the stack — `crewai 1.14.7`, `rich 14.3.4`, `litellm 1.89.3`, `openai 2.43`,
`langchain-core 1.4.8`, `langgraph 1.2.2` — so **those advisories are now fixed by upgrade**, not
accepted. Only the rows below remain, each with **no reachable fix** in the resolved tree.

## Code-scanning

| Alert | Location | Decision | Justification | GH reason | Date |
|---|---|---|---|---|---|
| #7 `py/clear-text-logging-sensitive-data` | `ziran/infrastructure/llm/litellm_client.py:81` | dismiss-false-positive | The `logger.warning` emits only `config.api_key_env` (the **name** of the env var), never the key value; the secret flows into `self._api_key` on a different branch and is never logged. | false_positive | 2026-06-18 |
| #9 `py/clear-text-logging-sensitive-data` | `ziran/infrastructure/llm/litellm_client.py:79` | dismiss-false-positive | Re-raise of #7 after spec-030 reformatted the same call site (line shift 81 to 79). Identical rationale: only the env var **name** is logged. Any future edit to this line will re-raise the alert; re-dismiss with this row as precedent. | false_positive | 2026-08-29 |

## Dependencies — accept-risk (no reachable fix)

The first four pip advisories affect ChromaDB 1.5.9, installed through the optional CrewAI extra.
Ziran passes a caller-supplied crew to `crew.kickoff()` and never starts a ChromaDB server.
CrewAI defaults to memory off and uses LanceDB for default memory when enabled.
The decisions below cover Ziran's own code, excluding independently deployed servers.

| Alert | Package | Sev | Advisory | Why it stays | GH reason | Revisit when |
|---|---|---|---|---|---|---|
| #84 | chromadb | critical | GHSA-f4j7-r4q5-qw2c — pre-auth code injection | `accept-risk-not-reachable`. No fix. Ziran never runs the server-side `FastAPI.create_collection`. | not_used | a fix ships or Ziran runs a ChromaDB server |
| #148 | chromadb | critical | GHSA-36p7-vc44-83pf (CVE-2026-45833) — code injection | `accept-risk-not-reachable`. No fix. Ziran never runs the server-side `FastAPI.update_collection`. | not_used | a fix ships or Ziran runs a ChromaDB server |
| #147 | chromadb | high | GHSA-2wm9-hf6c-p5cr (CVE-2026-45830) — authenticated cross-tenant data access | `accept-risk-not-reachable`. No fix. Ziran never runs the server-side `FastAPI.sync_auth_request` for collection operations such as `get`. | not_used | a fix ships or Ziran runs a ChromaDB server |
| #146 | chromadb | high | GHSA-xph7-9rjv-w5fr (CVE-2026-45831) — SimpleRBACAuthorizationProvider ignores permission scope | `accept-risk-not-reachable`. No fix. Ziran never runs the server-side `SimpleRBACAuthorizationProvider.authorize_or_raise`. | not_used | a fix ships or Ziran runs a ChromaDB server |
| - | pillow | medium | GHSA-rr9w-vmjp-9cg9 (CVE-2026-137940) - ImageMath integer division or modulo crash | `accept-risk-not-reachable`. No fix. `autogen-core` and `pdfplumber` pull in Pillow. Ziran never imports PIL, and no installed Python source outside PIL references `ImageMath`. | - | a fixed Pillow ships or Ziran or a dependency starts using `ImageMath` |

> **Resolved by upgrade (not accepted):** the litellm advisories (×5, incl. 2 critical),
> langchain-core (×3), langgraph, langgraph-checkpoint, langchain-openai, langchain-text-splitters,
> and the langchain LangSmith-prompt-pull advisory (#82) were all **fixed by the spec-025 upgrade**
> — removed from this table. `pytest` (GHSA-6w46) and the in-range pip/npm alerts were fixed by
> lockfile bump in spec 024.

## Dependencies — owner-accepted reached risks

All rows are **pip**, use `accept-risk-no-fix`, and record an explicit UTC revisit date.
Revisit on publication of a fixed orjson release or on the listed date, whichever comes first.
CI's unit tests reject waivers after their listed date.

| Advisory | Package | Reachable? | Justification | Owner accepted | GH reason | Revisit date (UTC) |
|---|---|---|---|---|---|---|
| PYSEC-2026-4403 | orjson 3.11.9 | yes | A compiled graph with a remote graph node reaches LangGraph SDK 0.4.6 at `langgraph_sdk/sse.py:105`, where `orjson.loads` decodes server event data. The LangSmith path is inactive with tracing off. CrewAI's default LanceDB memory path does not reach ChromaDB's HTTP decoder. | 2026-12-14 | — | 2027-01-13 |
| PYSEC-2026-4405 | orjson 3.11.9 | yes (decoder) | The LangGraph SDK 0.4.6 remote graph client calls `orjson.loads` with a bytearray at `langgraph_sdk/sse.py:105` and bytes at `langgraph_sdk/_async/http.py:307`–`:309`. The reviewed SDK paths do not pass a released memoryview. The LangSmith path is inactive with tracing off. CrewAI's default LanceDB memory path does not reach ChromaDB's HTTP decoder. | 2026-12-14 | — | 2027-01-13 |
| PYSEC-2026-4406 | orjson 3.11.9 | yes | The LangGraph SDK 0.4.6 remote graph client encodes caller-controlled graph input with compact `orjson.dumps` in `langgraph_sdk/_async/http.py:198` and `:295`. The LangSmith path is inactive with tracing off. CrewAI's default LanceDB memory path does not reach ChromaDB's HTTP encoder. | 2026-12-14 | — | 2027-01-13 |

With tracing off, the tracing gate at `langchain_core/callbacks/manager.py:2497`
keeps the reviewed LangSmith 0.8.18 paths
(`langsmith/client.py:2738`, `:2757`, and `:2785`) inactive. CrewAI 1.15.33
selects LanceDB for default memory at `crewai/memory/unified_memory.py:248`.
That path stays outside ChromaDB 1.5.9's HTTP encoder and decoder
(`chromadb/api/fastapi.py:124` and `:133`).

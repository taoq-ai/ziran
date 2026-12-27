# Plan

`ziran/domain/nesting.py` holds the limits. `_fits` reads a value once and decides. It keeps the
levels and the written size of each object it has read, so the answer depends on the value alone.
`_flat` lists a value in rows, which the arguments of a call share. Nothing copies a part of a value.

`bounded_call` applies both to each argument of a call and writes the names under `flat`. It runs in
the `AgentResponse` validator and in `record_call`. An adapter hands arguments on as they were sent.
Where a record is compared or used before one of the two ran, the adapter calls `bounded_call` itself:
the browser, Google ADK and OpenAI Agents. Pydantic AI has to rewrite the arguments first, so it calls
`bounded_call` before that and hands the names to `ToolIntercept.before`. `bounded` is only for a
value that is written as text. `with_flat` carries the names where an adapter builds a call from
chosen keys: AgentCore, OpenAI and its stream, SSE, WebSocket and the three formats of the browser.

`parse_json` reads text at any depth. `provenance.py` reads a call's arguments once for both
`call_args` and `flat_args`. The pipeline and the scope check read the names. `readable_args` masks
what they name, for each text that shows the arguments to a model or a person. `readable_reply` does
so for an answer that is an object: AgentCore, WebSocket and a configured path of the browser. REST
records no calls, so it uses `bounded_reply` alone, which leaves room for what holds an argument.

`DetectorPipeline.evaluate` keeps the other results when a built-in detector raises, and names the
detector in `DetectionVerdict.unread_by`. A flat call names `side_effect` there. `_settled` does both,
for the verdict of the detectors and for that of a nonce. `kept_review` in
`detectors/ensemble.py` is the one rule for what an attack keeps of its replies. All five executors
use it, and `--composite` uses `still_unread`, which it is built on.

Rollback: revert the commit. Results stored meanwhile stay readable.

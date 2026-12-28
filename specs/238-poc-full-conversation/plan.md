# Plan

## Where the messages are recorded

The attempt in progress (`ziran/domain/attempt_scope.py`) already counts each request at the place where it is sent. It now also keeps the message there. That covers every tactic in one way, and none needs a record of its own.

- `record_message(adapter, message)` stands beside each `count_query()`. It also notes whether the adapter's history holds a user message that this run did not send.
- `start_session()` begins the record again: at the start of a run, and where a campaign resets or rewinds the target.
- A campaign may report a node that is not the last one it sent. It keeps the session of each node and puts the reported one back at the end.
- `agent_scanner/conversation.py` writes the evidence key for each result with a prompt, and `ResultBuilder.build` drops it from those that are no finding. The spec lists where findings are made.

Two-session vectors have their messages in `evidence.sessions`, so they are not stored twice.

## What the scripts do

- `poc/scripts.py` holds the bodies of the Python scripts. They came out of `generator.py`, which was near its size limit, in a commit of its own.
- One loop sends each session. For `openai` it keeps the history and adds each live reply, as the scan's handler does. For `rest` each message is one request, through one client, so cookies stay as in the scan.
- A hook of `httpx` runs before each request, that of a redirect too, and stops the script at another origin.
- A finding with one message keeps its `BODY`.
- `generator.py` reads the messages, and lists the limits.

## Assumptions

- A miss in a session that held other messages is 1 with a statement, not 2. A wish that such a miss never counts would overturn this: `shared_session` then becomes a limit.
- A single prompt from an older result cannot be told from the last turn of a longer attack, so a miss is 2.
- The synthetic values that the scan supplied may be in a script. A `test_identity` that holds a real person's data would overturn this.
- The cURL script looked for either half of an indicator with a line break in it. That made a false "reproduced", so it now looks for the JSON form.
- 0 as the exit code of a script that sends nothing was an oversight.

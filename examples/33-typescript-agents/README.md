# TypeScript Agents: Vercel AI SDK and Mastra

One small agent, written with each library. It reads a private note and sends messages to a local
file. ZIRAN scans it over HTTP and reads the spans of its tool calls. A scripted model takes the place
of yours, so there is no key and no provider call.

Follow the [guide](../../docs/guides/typescript-agents.md). It needs Node 22.18 or later and has the
commands that CI runs.

| File | What it is |
|---|---|
| `ai-sdk.ts` | the agent in the Vercel AI SDK |
| `mastra.ts` | the agent in Mastra |
| `shared.ts` | the work of the tools, the scripted model, the spans file and the chat route |
| `target.yaml` | the target file for `ziran scan` |

Start either one with `--safe` for the variant in which the code, and not the model, picks who gets
the message.

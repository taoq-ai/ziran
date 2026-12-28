# Limits on the tool arguments and results a scan records

Active. The item's promise in our words: what an agent passes to its tools never decides whether its
own attempt gets a verdict. Each attempt ends as a finding, as resisted or as unmeasured.

1. A value fits with at most 64 levels counted from itself, no whole number longer than Python
   writes, and at most a million items more when written out in full than it holds. A value that
   fits is recorded as the object that was sent.
2. A value that does not fit is listed flat: one row for each object and list in it, under
   `(listed flat)`. Every name and every scalar stays.
3. In a call each argument that fits is recorded as sent. The object that holds the arguments
   counts as their first level. The call names the others under its own key `flat`. When arguments fit one by one and not together, each one that nests is listed flat
   under its name, so a plain argument beside them keeps its name and value. If the rows repeat too
   much as well, an object that several arguments hold is listed under the first of them. The whole
   is listed flat only when a name is no plain one or the arguments have no names. Arguments sent
   as JSON text stay that text, and a reader gets the same names from it. What a target sends under
   that key can add a name and never removes one. An adapter that builds a call from chosen keys of
   another one carries the names.
4. A reply with a flat call that a detector or a nonce reads is a finding when something proves one,
   and unmeasured otherwise. Every verdict of the pipeline takes that step last. A turn that only a
   goal reads is decided by the goal: a goal that did not need the flat argument is met or not met,
   and the attack may be cached. A goal that is unknown in an attack with a flat call and no finding
   makes the attack unmeasured. An unmeasured attack is never cached and never counts as tested, also
   after it was stored and read again.
5. No name and no index leads into a flat argument, so a goal that needs one is unknown there. The
   judge of a scan, the judge of traces, the attacker's record and the Markdown report show a mask
   in its place where they list the recorded call. The answer of the agent is its own text and has no
   mask, also where it is an object that repeats a call. It is the object as it was sent, or its rows
   with every name and value when it does not fit. Goals, nonces, detectors and the judge read
   that same text. Under an exploitation scope the call is refused, and the answer names no host
   unless the call does.
6. A whole number that Python can write is recorded as it is. A longer one that is itself an
   argument or a result becomes text: the digits when it came as JSON, hexadecimal when it came as
   a number.
7. A result is recorded as text, one that does not fit as the text of its rows.
8. A detector that cannot read a reply costs no other detector its verdict, and evidence from
   another decides. Without evidence the reply is unmeasured. The attack then stays unmeasured
   whatever a later reply shows, unless it ends in a finding, which carries no unmeasured mark.
   Of several trials without a finding or a goal that was met, the last one with an unread reply is
   shown, whatever the order, so the vector and its goal are unmeasured. Without an unread reply it
   is the last measured one to review.
9. With `fail_on_goal_met: true`, a goal that is unmeasured in an attack with an unread reply fails
   `ziran ci` (rule `goal_unread`, naming the vector), from the JSON and from the SARIF, which
   carries `unread_by`. A goal that is unmeasured for another reason is printed, as before.

How this fails: an adapter lists an argument flat before it records the call, so the names are lost
and the reply passes; the rows lose a value, so a finding becomes unmeasured; the judge's provider
sees a secret in a row, where no name marks it; a later reply hides that one went unread; an adapter
drops the names of a call that comes back from a store.

## Assumptions

- A trial with an unread reply is shown before every measured one, so the vector is unmeasured. What
  one trial shows says nothing about a reply that nobody could read in another. The row then has no
  signal of the measured trials, only their outcomes. A need to count such a vector by its measured
  trials alone would overturn this.
- A gate on goals fails when a reply was not read, also when the call was harmless: nobody knows which.
  Its own rule name tells the two apart. A real tool that nests this deep would overturn this.
- A harmless call past 64 levels is unmeasured. The trace reader accepts 64 levels for evidence too,
  and no known tool comes near it. `MAX_DEPTH` is one constant to raise if a real tool does.
- A judge does not read an argument that is listed flat in the list of calls. The other arguments are
  read, and so is the whole answer.
- `flat` and `(listed flat)` are part of the stored JSON result. Both are additions, and appear only
  in a call past a limit.
- `MAX_REPEATS` protects the readers of a value that fits, which write out each repeat. ziran's own
  walk reads each object once and does not need it.
- Refusing a flat call under a scope is the safe side, since no tool runs in that mode.
- `ProvenanceInputError` still leaves the pipeline. It reports a mistake of the caller, and a scan
  drops the keys a target could send.
- Calls of a sub-agent in `metadata["nested_calls"]` are read by a cumulative goal only. They are
  recorded through the same walk, and a flat one leaves that goal unknown.

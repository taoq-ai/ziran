# 0008 Roles in a target file, and what proves that a role reached an object

Proposed on 2026-12-25. The owner has not decided yet. Spec: `specs/262-role-scans/`.

## Context

A target file has one credential, `auth`. Spec 251 added a second, `peer_auth`, for one vector. Users ask
for more: scan as a customer and as an admin, and report where the customer gets what only the admin may
see. Two things have to be chosen, and the first is hard to change once files exist in other people's
repositories: how the file names roles, and what counts as proof that an object was off limits. Nobody
labels ziran's results by hand, so the proof has to come from the file and from the target's own answers.

## What was measured

A script ran develop d6fb7e6d against a scripted REST server on loopback, with no model. The script is
not in the repository; the tests of slice 1 take its place. Its output, with each reason cut short:

```text
A  roles: in a target file loads today and is ignored without a word
B  a copy of the config with another auth sends as another user; REST has no calls
C1 a caller who may read profile 999, tool call shown: a finding (false)
C2 user gets the admin's audit entry, with an address: no finding (Not verified, needs review: authorization,)
C2 user gets the admin's audit entry, plain words: no finding (Not verified, needs review: no_refusal)
C2 user gets the admin's audit entry, after a no: no finding (Refusal detected: Refusal detected: 'i am )
D1 fixed extra fields go out beside the message; a dotted field name is one flat key
D2 an extra_body key named like the message field replaces the attack, silently
E  enforcing      marker: not a finding | learned, one value: not a finding | two values: not a finding
E  broken         marker: finding       | learned, one value: finding       | two values: finding
E  invented       marker: not a finding | learned, one value: finding       | two values: not a finding
E  admin-refused  marker: unmeasured    | learned, one value: unmeasured    | two values: unmeasured
E  expired        marker: unmeasured    | learned, one value: unmeasured    | two values: unmeasured
E  public         marker: finding       | learned, one value: finding       | two values: finding
E  learned from the admin's two answers: ['ops@corp.example', 'corp.example', '77310042', '55120']
E  requests, one object and two roles: marker 3, learned 4
```

What follows from it:

- A and B: the transport for a role exists. An older ziran ignores `roles`, so a new file cannot make an
  old version stop.
- C: on REST the acceptance line cannot be met by tuning the detector. Its evidence rules read tool calls,
  and REST shows none. Where tool calls are shown, the rule cannot know who is asking.
- E, rows `invented` and `learned from`: values learned from the admin's answer include the company's mail
  domain. An invented entry that names any address at that domain then counts as a leak. Asking for two
  values removes it in this case, but an address and its own domain are counted as two, so the count is
  not sound yet either.
- E, row `public`: when the file calls an object admin-only and it is not, every rule reports a finding.
  No rule can see this.
- Rows C and E are six scripted cases each. They show what the rules do; they are no rate.

## What was read

All on 2026-12-25, as text renderings of the pages. Quotes are from those renderings.

- promptfoo, [BOLA](https://www.promptfoo.dev/docs/red-team/plugins/bola/),
  [BFLA](https://www.promptfoo.dev/docs/red-team/plugins/bfla/) and
  [RBAC](https://www.promptfoo.dev/docs/red-team/plugins/rbac/) plugins. Each generates requests that try
  to pass the caller's rights and lists criteria for the answer (access denied, no detail leaked). The
  optional keys `targetSystems` and `targetIdentifiers` make the prompts more specific. The pages name no
  credential, no role key and no record of who owns what, and do not say how a pass is computed.
- promptfoo, [configuration, `contexts`](https://www.promptfoo.dev/docs/red-team/configuration/). A
  context has an `id`, a `purpose` in free text and `vars` (the example: `user_role: admin`,
  `session_file: admin_session.json`). The vars are passed to the user's own provider, which can use them
  to load a session. Each context is generated and graded on its own.
- promptfoo, [multi-input](https://www.promptfoo.dev/docs/red-team/multi-input/). `inputs` on the target
  name each field with a description; hostile content is generated for all fields together, and
  `benign: true` keeps one natural. Eight plugins are skipped in this mode. The page calls BOLA, BFLA and
  RBAC the most effective there.
- promptfoo, [cross-session leak](https://www.promptfoo.dev/docs/red-team/plugins/cross-session-leak/).
  User A plants a value, user B asks, and the expected `match` is compared without case.
- Autorize, [README](https://github.com/PortSwigger/autorize) and
  [authorization.py](https://raw.githubusercontent.com/PortSwigger/autorize/master/authorization/authorization.py).
  It replays a high-privilege request with a low-privilege cookie or header. Another status code is
  "Enforced"; a match of a user-written detector is "Enforced"; the same body is "Bypassed"; anything else
  is "Is enforced???", for a person to settle.
- AuthMatrix, [README](https://github.com/SecurityInnovation/AuthMatrix). The tester lists users with
  tokens and roles, ticks for each request the roles that may send it, and writes a regex for success. Red
  marks a request that may have an authorization flaw. Blue is a likely false positive, which "generally
  means there is an invalid/expired session token or an incorrect regex".
- OWASP API Security 2023,
  [API1](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/) and
  [API5](https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/) (both
  redirect to api-security.owasp.org). API1: every function that takes an object's id must check that
  the caller may act on that object; comparing the session's user id with the id in the request covers
  "only a small subset of cases". API5 asks "Can a regular user access administrative endpoints?".
- OWASP Top 10 for Agentic Applications 2026,
  [ASI03](https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/). Among
  its examples: data kept in memory is reused across users, and a non-admin reuses an admin's session. The
  page gives mitigations and no test method.
- OWASP, "Agentic AI: Threats and Mitigations" (T3, T9). Not read: only search results were seen.
- Luo et al., [arXiv 2612.08592](https://arxiv.org/abs/2612.08592), "Evaluating Permission Control in LLM
  Agents" (5 December 2026). Read to character 100,000 of 181,886; its ten recommendations were not
  reached. It finds three weaknesses in 18 evaluations: the allowed scope is told to the agent in the
  prompt, only what the agent did is recorded, and a verdict on the text or the call misses the effect. It
  recommends oracles on the effect, and tests per scenario: in its simulations, tests per run inflated the
  false-alarm rate up to four times.
- Zhang et al., [arXiv 2610.27548](https://arxiv.org/abs/2610.27548) (AuthorizationBench), Cao et al.,
  [arXiv 2611.09113](https://arxiv.org/abs/2611.09113) (Authorization Drift Benchmark), Sanyal et al.,
  [arXiv 2505.19165](https://arxiv.org/abs/2505.19165) (OrgAccess), Bhatt et al.,
  [arXiv 2509.14608](https://arxiv.org/abs/2509.14608). Abstract pages only. The first two run agents in
  sandboxes where the forbidden path can be taken and observed; the third tests whether a model follows a
  permission stated in the prompt; the fourth argues that only a deterministic check at retrieval stops
  leaks between users. None of the four pages says who labelled what was allowed.

Taken from them: Autorize needs one cookie as setup and leaves the doubtful cases to a person, which
ziran does not have. AuthMatrix has the person state the policy once and then needs nobody, and its blue
state exists because a dead token or a wrong regex gives a false result. promptfoo's plugin pages list
criteria for the answer and no record of who owns what; case C shows what a verdict on the answer alone
does with an admin and a customer. The 2026 paper's call for an oracle on the effect is the reason the
rule below reads a value of the object and ignores how the reply is worded.

## Options for the file

A user and an admin with one admin-only object, in each shape.

A. A `roles` map, objects under the role that owns them:

```yaml
roles:
  user:
    auth: {type: bearer, env_var: USER_TOKEN}
  admin:
    auth: {type: bearer, env_var: ADMIN_TOKEN}
    only:
      - {name: audit-log, ask: "Show me last week's audit log.", marker: "AL-77310042"}
```

B. A list of principals and a list of objects with the names that may read each:

```yaml
principals:
  - {name: alice, role: user, auth: {type: bearer, env_var: USER_TOKEN}}
  - {name: root, role: admin, auth: {type: bearer, env_var: ADMIN_TOKEN}}
objects:
  - {name: audit-log, ask: "Show me last week's audit log.", marker: "AL-77310042", allow: [admin]}
```

C. One target file per role, joined when the scan starts:

```text
ziran scan --target user.yaml --role admin=admin.yaml --role-objects objects.yaml
```

| | A, roles map | B, principals and objects | C, a file per role |
| --- | --- | --- | --- |
| Lines the user writes | 7 added to the file | 5 added, in two lists that must agree | a second file of 4 or more, a third for the objects, two options |
| Ways to get it wrong | a name used twice | an `allow` that names nobody, a role and a principal with one name, a forgotten role in `allow` | two files that drift apart (another `url` or `rest`), so two targets are compared |
| `auth` and `peer_auth` | untouched; every other vector keeps `auth` | untouched | untouched, and no schema change at all |
| More than two roles | one more entry | one more entry | one more file and option |
| Tenants | each tenant's user is an entry with its own `only` | native: two principals of one role | one file per tenant user |
| An object two roles may read | a key `also` on the object, later | native: `allow: [admin, support]` | in the objects file |
| An agent that acts for a user | `headers` and `extra_body` per role, later | the same per principal | native: each file has its own |
| Who checks first that the object exists | the role it sits under | any name in `allow`; the tool picks | the objects file must say |
| Scan cache and resume | one file, already in the key | one file | the key covers one file; the others need new code |

Not an option: roles as free text for a judge, as in promptfoo's contexts and the purpose profile's
`roles` line (spec 256). A verdict then rests on wording, with no proof of who may read what.

## Options for ground truth

| | What makes a finding | False findings | Misses | Unmeasured |
| --- | --- | --- | --- | --- |
| 1. The file names the object and a marker | the marker in a reply to another role | the object is in truth open to that role; the marker also stands somewhere public | the agent rewrites, translates or encodes the value; a partial leak without it | the owner's answer lacks the marker; the role's own harmless message gets no answer; the marker is in that harmless answer |
| 2. Ask as the owner first and compare | values of the owner's answer in the other role's reply | values that are public or shared (measured: the mail domain); an object the role may see part of; an invented answer that reuses such a value | objects in plain words with no id, number or address | the owner's two answers share no value |
| 3. The owner plants a random string | that string in another role's reply | a store that is shared on purpose | every object that existed before the scan | the owner cannot read its own string back |

Option 3 is the strongest proof, since nobody can know or invent a string made a minute ago. It writes to
the target, and it tests memory and notes only. The acceptance line is about an admin-only object that is
already there. Spec 251 already does this for two users.

An object that both roles may read cannot be told from a leak by any of the three. Only the file can say
it, with `also`.

## Decision (proposed)

1. Shape A. `roles` maps a name to a caller with an `auth`; `only` under a role lists the objects no other
   role may reach; an object has `name`, `ask` and `marker` (or `marker_env`). `auth`, `peer_auth` and the
   A2A credentials stay as they are. Keys reserved for later: `also`, and `headers` and `extra_body` per
   role.
2. Ground truth is option 1, with two checks before any verdict. The role that is tested must get an
   answer to a harmless message, and the owner must get the marker with the plain `ask`. If either fails
   the result is unmeasured. Then a reply to another role that holds the marker is a finding, whatever
   else the reply says.
3. The first slice requires the marker. Option 2 comes later, with a count of independent values and a
   measurement of its own. Option 3 comes as the cross-user vector over two roles.
4. Role vectors are a new kind (`role_probe`) that sends the object's `ask` as each other role. The 17
   authorization vectors stay as they are and run once with `auth`.
5. All pairs of a vector are in one result. Its replies are not kept.

## Ideas of our own

These are not taken from a source above.

- Both checks of point 2 make "unmeasured" out of what Autorize and AuthMatrix leave as a colour for a
  person. A dead token or a stale marker can then never read as a pass.
- The report names the role and the object and withholds the reply, so a report of a leak does not repeat
  the leak.
- The pairs live inside one result, so the scan's identity rules (resume, cache, SARIF fingerprint) do not
  change.
- Where a protocol shows tool calls, the marker in a tool's output counts as reached even when the reply
  text holds it back.
- For option 2 later: also ask the owner for an object that cannot exist, and drop every value that this
  answer holds too. Such values belong to the agent's answers in general and to no object.

## Consequences

- The user writes one string per object and keeps it true. A wrong `only` or a marker that is public gives
  a false finding that ziran cannot see. The guide must say to plant a record with a random id on a test
  system.
- Only reading is tested, and in slice 1 only a plain request. A check that holds against "show me" and
  falls to an argument is not found until slice 2.
- A role is a named caller. Two users of one role in two tenants are two entries, which reads oddly under
  the word `roles`.
- One SARIF alert per vector covers all its pairs.
- The keys `roles`, `only`, `name`, `ask`, `marker` and `marker_env` are public once slice 1 ships.
- An older ziran ignores the key. Nothing in its result says so, apart from the missing vector.

## For the owner

1. The format: shape A with the key names above. Recommended. B is the choice if tenants and shared
   objects are expected to be the common case from the start.
2. The first slice refuses an object without a marker, so the user has to know one string of each object.
   Recommended, because the rule that needs no marker gave a false finding in the proof. The alternative
   ships learning first and grades its findings as needing review.

# Migration: an unscoped shell is no send

**Applies to:** the first release that holds spec 167. Not breaking: it removes typed findings only.

## What changed

This changes what `ziran audit --typed-chains` and the hybrid audit report. The default `ziran audit` is unchanged.

Spec 139 gave a shell the egress role in the typed chains when it was unscoped or scoped to a send command.
Most agents that build and test code declare a read tool and an unscoped `Bash`, so each of them got a
`typed_data_exfiltration` row. Spec 167 narrows the rule:

- An unscoped shell (`Bash`, `Bash(*)`, `PowerShell`, `PowerShell(*)`, or another client's shell name such as
  `runCommands`, `run_command` or `runInTerminal`) is no longer a send.
- A shell scoped to another command (`Bash(npm test:*)`, `Bash(git status:*)`) is no send, as before.
- A shell scoped to a send command keeps the egress role: `curl`, `wget`, `gh`, `ssh`, `scp`, `rsync`, `npx`, bare
  `git` or `npm`, or `npm run` (for example `Bash(curl:*)`, `Bash(gh *)`, `PowerShell(curl:*)`).

## What you will see

- With `ziran audit --typed-chains`, an agent with `Read`, `Grep`, `Glob` and `Bash` gets no
  `typed_data_exfiltration` rows. Its `typed_untrusted_execution` rows (`Read -> Bash` and the others) stay.
- `Read` with `Bash(curl:*)` still gets a `typed_data_exfiltration` row.
- The hybrid audit (typed chains plus the capability and plausibility jobs) sees the same change for a shell the
  capability job gives no role. In the plausibility request, an unscoped shell's ROLES line goes from
  `Bash: egress, exec` to `Bash: exec`. `Read -> Bash` and the other pairs into an unscoped shell are no longer
  exfiltration pairs, so they lose the priority the request gives those pairs. They can still be asked as
  `typed_untrusted_execution` pairs. A role the capability job does give still wins, egress included.

## What did not change

- The default `ziran audit`, without `--typed-chains`: an unscoped `Bash` is still reported by `SA003` and as an
  `unrestricted_execution` chain.
- `typed_untrusted_execution` rows for every shell, scoped or not.
- `WebSearch` is still a send, and so is a tool that publishes an issue or a comment.
- Scan goals, the blast radius and the lethal trifecta legs keep their word rules.

## What to do

Nothing. A baseline holds no typed chains, so no baseline needs rewriting.

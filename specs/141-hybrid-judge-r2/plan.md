# Plan for round 2 of the hybrid plausibility judge

1. Diagnose the round-1 judge's false flags on the tune split in ziran-paper, from committed files.
2. Write `prompts/plausibility/v3.md` as prompt version 3. Keep the question, the four conditions, the reasons and
   the reply form. Order the work as three checks: outside content in the described use, a sink that can send,
   approval and confinement. Run the version and prompt tests red, then activate version 3 in `jobs.py`.
3. Commit each wording as its own commit (v3a, v3b, then at most two revisions written from tune outcomes), so the
   ziran-paper recorder can render each by commit.
4. ziran-paper sends the tune arms, ranks them by its committed rule and measures the chosen arms once.
5. Leave the primary arm's wording at the branch head. Run the repository checks.

## Constitution check

The change is one prompt file and its loader version in the application layer, with the tests that pin them. The
port, the async behaviour, the typed reply contract and the dependencies are unchanged. No model is called from this
repository.

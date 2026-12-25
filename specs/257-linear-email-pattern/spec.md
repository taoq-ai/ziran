# Keep authorization checks responsive

Active. Scanning a long reply must finish promptly while retaining the same PII findings.

1. Each authorization pattern finishes within a second locally on 2 MiB of repeated
   letters, separators or digits.
2. One, multiple and absent addresses produce the same counts, including Unicode,
   punctuation and adjacent addresses.
3. Measure response and tool result patterns at 20,000 and 40,000 characters.
   Fix small quadratic cases and report any remaining ones for follow-up.

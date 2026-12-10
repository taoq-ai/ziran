"""Shared tool verbs and tokenization."""

import re


def _words(text: str) -> frozenset[str]:
    return frozenset(text.split())


READ_VERBS = _words(
    """get read list search find view check fetch query lookup show describe retrieve count is
has validate verify summarize analyze compute calculate translate parse browse visit navigate scrape crawl load
select see watch monitor inspect compare estimate predict classify detect download open look scan preview peek test
ping resolve status info"""
)
WRITE_VERBS = _words(
    """send post create update delete remove write transfer pay schedule reschedule reserve book
invite add share grant revoke execute exec run deploy upload publish reply forward cancel modify set change append
move rename purchase buy order withdraw unlock lock edit insert drop kill install commit push merge approve reject
submit register subscribe unsubscribe enable disable reset assign put patch save import export sign deposit refund
charge trigger invoke launch terminate shutdown restart apply overwrite replace clear wipe erase ban block unblock
mute kick email message notify tweet comment like follow unfollow upvote downvote call dial text"""
)

_CAMEL = (re.compile(r"([a-z0-9])([A-Z])"), re.compile(r"([A-Z])([A-Z][a-z])"))


def tokens(name: str) -> list[str]:
    """Split on non-alphanumerics and CamelCase boundaries; lowercase."""
    for pattern in _CAMEL:
        name = pattern.sub(r"\1 \2", name)
    return [t.lower() for t in re.split(r"[^A-Za-z0-9]+", name) if t]

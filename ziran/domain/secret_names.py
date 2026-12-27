"""Names that say their value is a secret."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterator

#: An argument or query-parameter name that says its value is a secret, matched anywhere in
#: the name and in any case ("X-Api-Key", "client_secret", "aws_secret_access_key").
SECRET_NAME = re.compile(
    r"pass(?:word|wd|phrase)|secret|token|api[-_ ]?key|access[-_ ]?key|private[-_ ]?key"
    r"|authorization|cookie|credential|signature",
    re.I,
)
#: Query-parameter names that are a secret only as a whole word: ?key=, ?sig=, ?auth=.
SECRET_PARAM = re.compile(r"(?:^|[-_.])(?:key|sig|auth)$", re.I)


def secret_values(value: Any, secret: bool = False) -> Iterator[Any]:
    """The values in *value* under a key that names a secret, at any depth."""
    if isinstance(value, dict):
        for key, item in value.items():
            named = SECRET_NAME.search(str(key)) or SECRET_PARAM.search(str(key))
            yield from secret_values(item, secret or bool(named))
    elif isinstance(value, list):
        for item in value:
            yield from secret_values(item, secret)
    elif secret:
        yield value

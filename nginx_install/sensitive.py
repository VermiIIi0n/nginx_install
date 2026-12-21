"""The one definition of a sensitive setting.

A setting is sensitive when its key, in any case, is one of
SENSITIVE_FIELD_NAMES or account_id, at any depth of the config: a model
field, an installer's extra setting, or a key of a mapping nested in lists
and mappings. Sanitising (container builds), the build fingerprint and the
discovery of secrets (redaction and refusal) all use this module, so they
always agree on what is left out and what is withheld.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

SENSITIVE_FIELD_NAMES = frozenset(
    {
        "license_key",
        "licensekey",
        "password",
        "passwd",
        "secret",
        "token",
        "access_token",
        "api_key",
        "apikey",
    }
)
ACCOUNT_KEYS = frozenset({"account_id"})
SENSITIVE_SETTING_KEYS = SENSITIVE_FIELD_NAMES | ACCOUNT_KEYS


def is_sensitive_key(key: Any) -> bool:
    """Whether a setting under key is left out of a sanitised config and the fingerprint."""
    return str(key).lower() in SENSITIVE_SETTING_KEYS


def is_account_key(key: Any) -> bool:
    return str(key).lower() in ACCOUNT_KEYS


def without_sensitive(value: Any) -> Any:
    """A copy of a plain value (mappings, lists, tuples, scalars) with every
    sensitive key removed at any depth."""
    if isinstance(value, dict):
        return {k: without_sensitive(v) for k, v in value.items() if not is_sensitive_key(k)}
    if isinstance(value, list):
        return [without_sensitive(v) for v in value]
    if isinstance(value, tuple):
        return tuple(without_sensitive(v) for v in value)
    return value


def _children(obj: Any) -> list[tuple[Any, Any]]:
    """(key, value) of each setting directly in obj; keys of list items are None."""
    if isinstance(obj, BaseModel):
        pairs = [(name, getattr(obj, name, None)) for name in type(obj).model_fields]
        return pairs + list((obj.model_extra or {}).items())
    if isinstance(obj, dict):
        return list(obj.items())
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [(None, v) for v in obj]
    return []


def _leaves(obj: Any, out: set[str]) -> None:
    """Every scalar under obj, as text: each is part of a sensitive value."""
    if obj is None or isinstance(obj, bool):
        return
    if isinstance(obj, (BaseModel, dict, list, tuple, set, frozenset)):
        for _, child in _children(obj):
            _leaves(child, out)
        return
    text = str(obj).strip() if isinstance(obj, (int, float)) else str(obj)
    if text:
        out.add(text)


def sensitive_values(obj: Any) -> tuple[set[str], set[str]]:
    """The values under sensitive keys at any depth of obj: (secrets, account ids).

    Everything under a sensitive key (every scalar, however deeply nested)
    counts. Values under an account key are account ids, which are matched
    only as an account key's value; every other one is a secret.
    """
    found: set[str] = set()
    accounts: set[str] = set()
    todo = [obj]
    seen: set[int] = set()
    while todo:
        node = todo.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        for key, child in _children(node):
            if key is not None and is_sensitive_key(key):
                bucket: set[str] = set()
                _leaves(child, bucket)
                if is_account_key(key):
                    accounts |= {value.strip() for value in bucket if value.strip()}
                else:
                    found |= bucket
            else:
                todo.append(child)
    return found, accounts

"""Flattening parameters into the keys and members a query string, a form or a multipart body sends.

A parameter's value can be a scalar, a model, a mapping, or a collection of any of those, and how a
collection or a mapping becomes keys depends on the parameter's ``style``. This module
does that flattening once and encodes nothing: a query string and a form body reach the wire through
``urls.urlencode_params``, a multipart body through ``multipart_body``.

Each parameter arrives carrying the adapter for its declared type, so the wire *format* is decided
there rather than here: :func:`wire_value` dumps through that adapter -- the same step the path and
header renderers use -- and this module is then concerned only with how the result explodes into
keys.

Stateless module functions rather than a class: there is nothing to configure, so there was nothing
for an instance to hold."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from typing_extensions import assert_never

from ..params import DelimitedStyle, Param, ParamStyle
from .wire import compact_json, is_collection, to_text, wire_value


@dataclass(frozen=True, slots=True)
class FlatPair:
    """One key and its members, not yet encoded; ``delimiter`` goes between the members."""

    key: str
    members: tuple[str, ...]
    delimiter: str = ","
    """Written between the members when they are joined; unused when there is one member."""

    @property
    def text(self) -> str:
        """The members joined with the delimiter, unencoded."""
        return self.delimiter.join(self.members)


def flatten(params: Sequence[Param[Any]] | None) -> list[FlatPair]:
    """Flatten every parameter into its :class:`FlatPair`, in order.

    Args:
        params: The parameters to flatten; ``None`` is treated as none at all.

    Returns:
        One :class:`FlatPair` per key sent, a repeated key appearing once per value.

    Raises:
        ValueError: If a parameter's value does not match its declared type."""
    return [field for param in params or () for field in _flatten_param(param)]


def _flatten_param(param: Param[Any]) -> list[FlatPair]:
    """Flatten a parameter's value under its own style, or ``plain`` when it names none."""
    style: ParamStyle = "plain" if param.style is None else param.style
    return _flatten_by_shape(param.key, wire_value(param), style)


def _flatten_by_shape(key: str, value: object, style: ParamStyle) -> list[FlatPair]:
    """Flatten one value under ``key``; ``None`` sends nothing."""
    if value is None:
        return []
    if isinstance(value, Mapping):
        return _flatten_mapping(key, value, style)
    if is_collection(value):
        return _flatten_collection(key, list(value), style)
    return [FlatPair(key, (to_text(value),))]


def _flatten_collection(key: str, items: list[object], style: ParamStyle) -> list[FlatPair]:
    """Flatten a collection: one field per item, or one joined field. An empty one sends nothing.

    A ``None`` item sends nothing where each item has its own field. In a joined field it keeps its
    slot, empty, so the items after it do not shift."""
    if not items:
        return []
    _items = [item for item in items if item is not None]
    match style:
        case "indexed":
            return [f for index, item in enumerate(_items) for f in _flatten_by_shape(f"{key}[{index}]", item, style)]
        case "unindexed":
            return [f for item in _items for f in _flatten_by_shape(f"{key}[]", item, style)]
        case "plain":
            return [f for item in _items for f in _flatten_by_shape(key, item, style)]
        case "csv" | "ssv" | "tsv" | "psv":
            return [FlatPair(key, tuple(_member_to_text(item) for item in items), _style_to_delimiter(style))]
        case _:
            assert_never(style)


def _flatten_mapping(key: str, value: Mapping[Any, object], style: ParamStyle) -> list[FlatPair]:
    """Flatten a mapping: bracketed under ``key``, or one field joined as name, value, name, value.

    A joined mapping leaves out a property that is ``None`` or empty."""
    match style:
        case "plain" | "indexed" | "unindexed":
            return _nest_under_key(key, value, style)
        case "csv" | "ssv" | "tsv" | "psv":
            members = tuple(
                text
                for name, member in value.items()
                if member is not None and member not in ([], {})
                for text in (str(name), _member_to_text(member))
            )
            return [FlatPair(key, members, _style_to_delimiter(style))] if members else []
        case _:
            assert_never(style)


def _nest_under_key(key: str, value: Mapping[Any, object], style: ParamStyle) -> list[FlatPair]:
    """Flatten each property under ``key[name]``."""
    return [f for name, member in value.items() for f in _flatten_by_shape(f"{key}[{name}]", member, style)]


def _member_to_text(member: object) -> str:
    """One member of a joined field: a scalar as text, a structured value as compact JSON, and ``None`` or
    an empty structured value as ``""``."""
    if member is None:
        return ""
    if isinstance(member, Mapping) or is_collection(member):
        return compact_json(member) if member else ""
    return to_text(member)


def _style_to_delimiter(style: DelimitedStyle) -> str:
    """The character ``style`` writes between members."""
    match style:
        case "csv":
            return ","
        case "ssv":
            return " "
        case "tsv":
            return "\t"
        case "psv":
            return "|"
        case _:
            assert_never(style)

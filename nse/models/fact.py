# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""A fact the instrument cannot vouch for: neither True nor False.

``None`` is falsy, so ``assert not observation.on_wire`` used to pass when the
capture could not say whether the probe was on the wire. :data:`UNKNOWN`
refuses to be read as a boolean: the same assertion now raises
:class:`InconclusiveError`. Compare with ``is True`` and ``is False``; test for
the third case with ``is UNKNOWN``.
"""

from __future__ import annotations

from typing import Any, NoReturn

from pydantic_core import core_schema


class InconclusiveError(ValueError):
    """A fact the instrument cannot vouch for was read as True or False."""


class Unknown:
    """The type of :data:`UNKNOWN`. There is only one instance."""

    _instance: Unknown | None = None

    def __new__(cls) -> Unknown:
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __bool__(self) -> NoReturn:
        raise InconclusiveError(
            "the instrument cannot say (UNKNOWN): this is neither True nor False. "
            "Compare with `is True` / `is False`, and read describe() for why."
        )

    def __repr__(self) -> str:
        return "UNKNOWN"

    def __reduce__(self) -> str:
        return "UNKNOWN"  # copy and pickle keep the one instance

    @classmethod
    def __get_pydantic_core_schema__(cls, source: Any, handler: Any) -> core_schema.CoreSchema:
        # In a model, UNKNOWN is read from and written as null (JSON) / None.
        return core_schema.no_info_plain_validator_function(
            _validate,
            serialization=core_schema.plain_serializer_function_ser_schema(lambda _: None),
        )


def _validate(value: object) -> Unknown:
    if value is None or isinstance(value, Unknown):
        return UNKNOWN
    raise ValueError(f"expected True, False or UNKNOWN, got {value!r}")


#: The instrument cannot say. Raises :class:`InconclusiveError` when read as a bool.
UNKNOWN = Unknown()

#: True and False are findings; UNKNOWN is not.
Fact = bool | Unknown

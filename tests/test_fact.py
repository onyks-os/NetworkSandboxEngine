"""UNKNOWN: a fact the instrument cannot vouch for, which refuses to be a bool."""

from __future__ import annotations

import copy
import pickle

import pytest
from pydantic import ValidationError

from nse import UNKNOWN, Endpoint, Fate, InconclusiveError, StimulusResult, Unknown


def test_unknown_cannot_be_read_as_a_bool() -> None:
    with pytest.raises(InconclusiveError, match="neither True nor False"):
        bool(UNKNOWN)
    with pytest.raises(InconclusiveError):
        assert not UNKNOWN
    assert UNKNOWN is not True
    assert UNKNOWN is not False


def test_there_is_one_unknown() -> None:
    assert Unknown() is UNKNOWN
    assert copy.copy(UNKNOWN) is UNKNOWN
    assert copy.deepcopy(UNKNOWN) is UNKNOWN
    assert pickle.loads(pickle.dumps(UNKNOWN)) is UNKNOWN
    assert repr(UNKNOWN) == "UNKNOWN"


def test_a_model_reads_null_as_unknown_and_writes_it_as_null() -> None:
    fate = Fate(seq=1, status="sent_not_seen", attempt=None, on_wire=None, received=False)
    assert fate.on_wire is UNKNOWN
    assert fate.model_dump()["on_wire"] is None
    assert fate.model_dump_json().count('"on_wire":null') == 1
    again = Fate.model_validate_json(fate.model_dump_json())
    assert again.on_wire is UNKNOWN
    assert again.received is False
    assert copy.deepcopy(fate).on_wire is UNKNOWN


def test_a_model_keeps_true_and_false_and_rejects_anything_else() -> None:
    for value in (True, False):
        assert (
            Fate(seq=1, status="on_wire", attempt=None, on_wire=value, received=None).on_wire
            is value
        )
    with pytest.raises(ValidationError):
        Fate(seq=1, status="on_wire", attempt=None, on_wire=[], received=None)


def test_a_stimulus_that_is_not_tcp_has_no_connected_fact() -> None:
    result = StimulusResult(
        kind="udp_round_trip",
        transport="udp",
        family=4,
        probe_id="ab" * 12,
        destination=Endpoint(address="10.0.1.1", port=9999),
        payload=b"x",
        outcome="could_not_run",
        stage="socket",
    )
    assert result.connected is UNKNOWN
    with pytest.raises(InconclusiveError):
        assert not result.connected  # "the connection did not complete" cannot pass here

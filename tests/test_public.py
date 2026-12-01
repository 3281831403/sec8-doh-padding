"""Public smoke tests for DoH padding handling."""

from __future__ import annotations

import pytest

from dohpad import (
    apply_padding,
    check_padding,
    decode_message,
    digest_record,
    encode_message,
    exchange,
    pad_length,
    strip_padding,
)


def test_trailing_option_round_trips():
    message = {
        "id": 7,
        "flags": 0,
        "qname": "example",
        "qtype": 1,
        "options": [{"code": 10, "value": "aabb"}],
    }
    wire = encode_message(message)
    assert decode_message(wire) == message
    assert encode_message(decode_message(wire)) == wire


def test_duplicate_and_truncated_options_are_refused():
    header = "00010000" + "01" + "61" + "0001"
    with pytest.raises(ValueError):
        decode_message(header + "0003000100" + "0003000101")
    with pytest.raises(ValueError):
        decode_message(header + "0003000100" + "00030005")
    nine = header + "".join("%04x000100" % code for code in range(1, 10))
    with pytest.raises(ValueError):
        decode_message(nine)


def test_pad_length_keeps_block_and_minimum():
    assert pad_length(100, 128, 4) == 28
    assert pad_length(0, 128, 4) == 128
    assert pad_length(126, 128, 4) == 130
    with pytest.raises(ValueError):
        pad_length(10, 128, 129)


def test_padding_is_replaced_and_stripped():
    base = {
        "id": 9,
        "qname": "example",
        "qtype": 1,
        "options": [{"code": 12, "value": "00"}],
    }
    padded = apply_padding(base)
    assert padded["padding"] >= 4
    assert check_padding(padded["message"], {})["ok"] is True
    assert strip_padding(padded["message"])["options"] == []
    with pytest.raises(ValueError):
        strip_padding(
            {"id": 9, "qname": "example", "qtype": 1,
             "options": [{"code": 12, "value": "ff"}]}
        )


def test_exchange_commits_one_padded_reply():
    state = {"answers": {"example": "203.0.113.7"}}
    query = apply_padding({"id": 21, "qname": "example", "qtype": 1})
    result = exchange({"wire": query["wire"]}, {}, state)
    assert result["ok"] is True
    assert result["reply"]["padding"] > 0
    assert result["digest"] == digest_record(result["reply"])
    assert state["stats"] == {"queries": 1, "padded": 1, "rejected": 0}
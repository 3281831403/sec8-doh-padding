"""DNS over HTTPS padding policy, sizing and session exchange.

A DoH endpoint carries a single EDNS(0) padding option (code 12) so that an
observer cannot read the question name out of the message length. A query is
decoded from its hex wire form, its padding is checked against the endpoint
policy, the answer is looked up in the session table, the reply is padded to
the response target and exactly one transaction is committed. Every size is
counted in octets even though the wire form itself is hex text.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping

PAD_CODE = 12
MAX_OPTIONS = 8
MAX_MESSAGE = 4096
MIN_PAD = 4
QUERY_BLOCK = 128
RESPONSE_TARGET = 468


def _fail(reason):
    return {"ok": False, "reason": reason, "reply": None, "digest": None}


def _hex_bytes(text):
    if not isinstance(text, str) or len(text) % 2:
        raise ValueError("hex text must have an even length")
    if any(char not in "0123456789abcdefABCDEF" for char in text):
        raise ValueError("hex text must be hexadecimal")
    return bytes.fromhex(text)


def digest_record(record):
    """Fold one session record into a stable transcript digest."""
    if not isinstance(record, Mapping):
        raise ValueError("record must be a mapping")
    canonical = json.dumps(
        dict(record), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def decode_message(text):
    """Decode the hex wire form into a query mapping."""
    raw = _hex_bytes(text)
    if len(raw) < 7:
        raise ValueError("message is shorter than the header")
    if len(raw) > MAX_MESSAGE:
        raise ValueError("message exceeds the size limit")
    msg_id = int.from_bytes(raw[0:2], "big")
    flags = int.from_bytes(raw[2:4], "big")
    if flags & 0x8000:
        raise ValueError("a query must not carry the response flag")
    qlen = raw[4]
    if not 1 <= qlen <= 63:
        raise ValueError("question name length is out of range")
    name_end = 5 + qlen
    if len(raw) < name_end + 2:
        raise ValueError("question name is truncated")
    label = raw[5:name_end]
    if b"." in label or b"\x00" in label:
        raise ValueError("question name must be a single label")
    try:
        qname = label.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("question name must be ascii") from exc
    qtype = int.from_bytes(raw[name_end:name_end + 2], "big")
    pos = name_end + 2
    options = []
    seen = set()
    while pos < len(raw):
        if pos + 4 > len(raw):
            raise ValueError("option header is truncated")
        code = int.from_bytes(raw[pos:pos + 2], "big")
        size = int.from_bytes(raw[pos + 2:pos + 4], "big")
        pos += 4
        if pos + size > len(raw):
            raise ValueError("option value is truncated")
        if code in seen:
            raise ValueError("option codes must not repeat")
        seen.add(code)
        options.append({"code": code, "value": raw[pos:pos + size].hex()})
        pos += size
    if len(options) > MAX_OPTIONS:
        raise ValueError("too many options")
    return {
        "id": msg_id,
        "flags": flags,
        "qname": qname,
        "qtype": qtype,
        "options": options,
    }


def encode_message(message):
    """Encode a query mapping back into the hex wire form."""
    if not isinstance(message, Mapping):
        raise ValueError("message must be a mapping")
    msg_id = message.get("id")
    flags = message.get("flags", 0)
    qtype = message.get("qtype", 1)
    options = message.get("options", ())
    for value, name in ((msg_id, "id"), (flags, "flags"), (qtype, "qtype")):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("message %s must be an integer" % name)
        if not 0 <= value <= 0xFFFF:
            raise ValueError("message %s is out of range" % name)
    qname = message.get("qname")
    try:
        label = qname.encode("ascii")
    except (AttributeError, UnicodeEncodeError) as exc:
        raise ValueError("question name must be ascii") from exc
    if not 1 <= len(label) <= 63 or b"." in label or b"\x00" in label:
        raise ValueError("question name must be a single label")
    if not isinstance(options, (list, tuple)):
        raise ValueError("options must be a sequence")
    if len(options) > MAX_OPTIONS:
        raise ValueError("too many options")
    out = bytearray()
    out += msg_id.to_bytes(2, "big")
    out += flags.to_bytes(2, "big")
    out.append(len(label))
    out += label
    out += qtype.to_bytes(2, "big")
    seen = set()
    for opt in options:
        if not isinstance(opt, Mapping):
            raise ValueError("option must be a mapping")
        code = opt.get("code")
        if isinstance(code, bool) or not isinstance(code, int):
            raise ValueError("option code must be an integer")
        if not 0 <= code <= 0xFFFF:
            raise ValueError("option code is out of range")
        if code in seen:
            raise ValueError("duplicate option code")
        seen.add(code)
        text = opt.get("value", "")
        value = _hex_bytes(text)
        out += code.to_bytes(2, "big")
        out += len(value).to_bytes(2, "big")
        out += value
    if len(out) > MAX_MESSAGE:
        raise ValueError("message exceeds the size limit")
    return bytes(out).hex()


def pad_length(size, block, minimum=MIN_PAD):
    """Octets of padding needed so that size plus padding fills whole blocks."""
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise ValueError("size must be a non-negative integer")
    if isinstance(block, bool) or not isinstance(block, int) or block < 1:
        raise ValueError("block must be a positive integer")
    if isinstance(minimum, bool) or not isinstance(minimum, int) or minimum < 1:
        raise ValueError("minimum must be a positive integer")
    if minimum > block:
        raise ValueError("minimum must not exceed the block")
    pad = (-size) % block
    if pad < minimum:
        pad += block
    return pad


def apply_padding(message, block=QUERY_BLOCK, minimum=MIN_PAD):
    """Return the query with a single zero padding option of the right length."""
    if not isinstance(message, Mapping):
        raise ValueError("message must be a mapping")
    options = [dict(opt) for opt in message.get("options", ())]
    stripped = [opt for opt in options if opt.get("code") != PAD_CODE]
    base = dict(message)
    base["options"] = stripped + [{"code": PAD_CODE, "value": ""}]
    size = len(_hex_bytes(encode_message(base)))
    pad = pad_length(size, block, minimum)
    base["options"] = stripped + [{"code": PAD_CODE, "value": "00" * pad}]
    wire = encode_message(base)
    if len(_hex_bytes(wire)) % block:
        raise ValueError("padded message is not block aligned")
    return {"message": base, "wire": wire, "padding": pad}


def strip_padding(message):
    """Drop the padding option, refusing anything but zero padding."""
    if not isinstance(message, Mapping):
        raise ValueError("message must be a mapping")
    kept = []
    found = 0
    for opt in message.get("options", ()):
        if not isinstance(opt, Mapping):
            raise ValueError("option must be a mapping")
        if opt.get("code") == PAD_CODE:
            found += 1
            value = _hex_bytes(opt.get("value", ""))
            if any(value):
                raise ValueError("padding must be zero bytes")
            continue
        kept.append(dict(opt))
    if found > 1:
        raise ValueError("padding option must not repeat")
    out = dict(message)
    out["options"] = kept
    return out


def check_padding(message, policy):
    """Verdict on the client padding of one decoded query."""
    if not isinstance(message, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("message and policy must be mappings")
    block = policy.get("block", QUERY_BLOCK)
    minimum = policy.get("minimum", MIN_PAD)
    limit = policy.get("max_message", MAX_MESSAGE)
    size = len(_hex_bytes(encode_message(message)))
    if size > limit:
        return {"ok": False, "reason": "size", "padding": 0}
    pads = [opt for opt in message.get("options", ()) if opt.get("code") == PAD_CODE]
    if len(pads) != 1:
        return {"ok": False, "reason": "absent" if not pads else "duplicate", "padding": 0}
    value = _hex_bytes(pads[0].get("value", ""))
    if any(value):
        return {"ok": False, "reason": "nonzero", "padding": len(value)}
    if len(value) < minimum:
        return {"ok": False, "reason": "minimum", "padding": len(value)}
    if size % block:
        return {"ok": False, "reason": "block", "padding": len(value)}
    return {"ok": True, "reason": None, "padding": len(value)}


def pad_response(message, policy):
    """Pad a reply up to the smallest block multiple at or above the target."""
    if not isinstance(message, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("message and policy must be mappings")
    block = policy.get("block", QUERY_BLOCK)
    target = policy.get("response_target", RESPONSE_TARGET)
    if isinstance(block, bool) or not isinstance(block, int) or block < 1:
        raise ValueError("block must be a positive integer")
    if isinstance(target, bool) or not isinstance(target, int) or target < 1:
        raise ValueError("response target must be a positive integer")
    aligned = ((target + block - 1) // block) * block
    reply = dict(message)
    reply["flags"] = int(message.get("flags", 0)) | 0x8000
    kept = [dict(opt) for opt in message.get("options", ()) if opt.get("code") != PAD_CODE]
    base = dict(reply)
    base["options"] = kept
    size = len(_hex_bytes(encode_message(base)))
    if size >= aligned:
        wire = encode_message(base)
        return {"message": base, "wire": wire, "padding": 0}
    while aligned - size < 4:
        aligned += block
    pad = aligned - size - 4
    base = dict(reply)
    base["options"] = kept + [{"code": PAD_CODE, "value": "00" * pad}]
    wire = encode_message(base)
    if len(_hex_bytes(wire)) != aligned:
        raise ValueError("padded reply is not block aligned")
    return {"message": base, "wire": wire, "padding": pad}


def exchange(request, policy, state):
    """Run one query exchange and commit a single session transaction."""
    if not isinstance(request, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("request and policy must be mappings")
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    answers = state.get("answers", {})
    replies = state.setdefault("replies", {})
    stats = state.setdefault("stats", {"queries": 0, "padded": 0, "rejected": 0})
    if not isinstance(answers, Mapping) or not isinstance(replies, dict):
        raise ValueError("session tables are malformed")
    if not isinstance(stats, dict):
        raise ValueError("session counters are malformed")
    for counter in ("queries", "padded", "rejected"):
        if not isinstance(stats.get(counter), int):
            raise ValueError("session counters are malformed")
    try:
        message = decode_message(request.get("wire"))
    except ValueError:
        stats["rejected"] += 1
        return _fail("wire")
    key = message["id"]
    if key in replies:
        record = replies[key]
        return {
            "ok": True,
            "reason": None,
            "reply": record,
            "digest": digest_record(record),
            "replay": True,
        }
    verdict = check_padding(message, policy)
    if not verdict["ok"]:
        stats["rejected"] += 1
        return _fail(verdict["reason"])
    qname = message["qname"]
    if qname not in answers:
        stats["rejected"] += 1
        return _fail("noanswer")
    padded = pad_response(message, policy)
    record = {
        "id": message["id"],
        "qname": qname,
        "answer": answers[qname],
        "padding": padded["padding"],
        "wire": padded["wire"],
    }
    digest = digest_record(record)
    replies[key] = record
    stats["queries"] += 1
    stats["padded"] += 1
    return {
        "ok": True,
        "reason": None,
        "reply": record,
        "digest": digest,
        "replay": False,
    }
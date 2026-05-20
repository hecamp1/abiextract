"""ABI parsing and Keccak-256 selector derivation.

Python's hashlib exposes SHA3-256, which pads differently from the Keccak-256
variant used by Ethereum tooling, so the permutation is implemented here.
"""

import json
from pathlib import Path

_MASK = (1 << 64) - 1
_RATE = 136

_ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

_ROTATIONS = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def _rotl(value, shift):
    if shift == 0:
        return value
    return ((value << shift) | (value >> (64 - shift))) & _MASK


def _permute(state):
    for constant in _ROUND_CONSTANTS:
        columns = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        delta = [columns[(x - 1) % 5] ^ _rotl(columns[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= delta[x]
        lanes = [0] * 25
        for x in range(5):
            for y in range(5):
                lanes[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl(state[x + 5 * y], _ROTATIONS[x][y])
        for x in range(5):
            for y in range(5):
                index = x + 5 * y
                left = lanes[(x + 1) % 5 + 5 * y]
                right = lanes[(x + 2) % 5 + 5 * y]
                state[index] = lanes[index] ^ ((~left & _MASK) & right)
        state[0] ^= constant
    return state


def keccak256(data):
    """Return the 32-byte Keccak-256 digest of *data*."""
    padded = bytearray(data)
    pad = _RATE - (len(padded) % _RATE)
    if pad == 1:
        padded.append(0x81)
    else:
        padded.append(0x01)
        padded.extend(b"\x00" * (pad - 2))
        padded.append(0x80)
    state = [0] * 25
    for offset in range(0, len(padded), _RATE):
        block = padded[offset:offset + _RATE]
        for lane in range(_RATE // 8):
            state[lane] ^= int.from_bytes(block[lane * 8:lane * 8 + 8], "little")
        _permute(state)
    return b"".join(state[index].to_bytes(8, "little") for index in range(4))


class ExtractorError(ValueError):
    """Raised when an ABI document cannot be interpreted."""


def canonical_type(param):
    declared = param.get("type")
    if not isinstance(declared, str) or not declared:
        raise ExtractorError("parameter is missing a type")
    if declared.startswith("tuple"):
        components = param.get("components") or []
        inner = ",".join(canonical_type(item) for item in components)
        return "(" + inner + ")" + declared[len("tuple"):]
    return declared


def canonical_signature(entry):
    name = entry.get("name")
    if not isinstance(name, str) or not name:
        raise ExtractorError("entry is missing a name")
    inputs = entry.get("inputs") or []
    return name + "(" + ",".join(canonical_type(item) for item in inputs) + ")"


def _digest(signature):
    return "0x" + keccak256(signature.encode("utf-8")).hex()


def normalize_abi(document):
    """Turn a decoded ABI document into selector and topic records."""
    if isinstance(document, dict):
        document = document.get("abi")
    if not isinstance(document, list):
        raise ExtractorError("ABI must be a JSON array or an object with an 'abi' key")
    records = []
    for index, entry in enumerate(document):
        if not isinstance(entry, dict):
            raise ExtractorError("entry " + str(index) + " is not an object")
        kind = entry.get("type", "function")
        if kind in {"constructor", "fallback", "receive"}:
            continue
        if kind not in {"function", "event", "error"}:
            raise ExtractorError("entry " + str(index) + " has unsupported type " + repr(kind))
        signature = canonical_signature(entry)
        digest = _digest(signature)
        records.append({
            "kind": kind,
            "name": entry["name"],
            "signature": signature,
            "selector": digest[:10] if kind == "function" else "",
            "topic": digest if kind == "event" else "",
            "anonymous": bool(entry.get("anonymous", False)),
        })
    return records


def load_abi(path):
    """Read and normalise an ABI file from disk."""
    text = Path(path).read_text(encoding="utf-8")
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ExtractorError(str(path) + ": " + exc.msg + " at line " + str(exc.lineno)) from exc
    return normalize_abi(document)

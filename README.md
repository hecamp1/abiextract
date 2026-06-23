# abiextract

A small extractor for Ethereum contract ABIs. Given an ABI JSON document it
computes four-byte function selectors and 32-byte event topics, keeps them in a
SQLite table, and can dump the table to CSV for downstream analysis.

## Motivation

Selectors come from the Keccak-256 digest of the canonical signature, not from
the NIST SHA3-256 that `hashlib` ships. The permutation therefore lives in
`abiextract/core.py`. That keeps the package dependency free at the cost of
speed: expect a few thousand signatures per second.

## Behaviour

- `function` entries yield a selector (`0x` plus eight hex characters).
- `event` entries yield a topic (`0x` plus sixty-four hex characters); anonymous
  events are flagged in the stored row.
- `error` entries are recorded with a canonical signature only.
- `constructor`, `fallback` and `receive` entries are skipped.
- Tuple types expand recursively, so `tuple[]` with components becomes
  `(address,(uint256,bool))[]`.
- Re-running on the same file replaces matching signatures instead of appending.

## Usage

```sh
python -m abiextract.cli token.abi.json --selectors
python -m abiextract.cli token.abi.json --events --json
python -m abiextract.cli token.abi.json --db build/abi.sqlite3 --csv build/selectors.csv
```

`--csv` without `--db` writes the filtered selection straight to disk.

## Caveats

The Keccak implementation is pure Python and unoptimised; it suits inspection
scripts and fixtures rather than high-volume indexing. ABI files are read into
memory in one pass, so very large documents should be split first.

## Tests

```sh
python -m unittest discover -s tests -t . -v
```

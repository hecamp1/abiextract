"""Unit tests for selector derivation, storage and the CLI."""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from abiextract import cli, core, store

TOKEN_ABI = [
    {
        "type": "function",
        "name": "transfer",
        "inputs": [
            {"name": "to", "type": "address"},
            {"name": "amount", "type": "uint256"},
        ],
        "outputs": [{"name": "", "type": "bool"}],
    },
    {
        "type": "event",
        "name": "Transfer",
        "inputs": [
            {"name": "from", "type": "address", "indexed": True},
            {"name": "to", "type": "address", "indexed": True},
            {"name": "value", "type": "uint256", "indexed": False},
        ],
    },
    {
        "type": "error",
        "name": "InsufficientBalance",
        "inputs": [{"name": "available", "type": "uint256"}],
    },
    {"type": "constructor", "inputs": [{"name": "supply", "type": "uint256"}]},
]


class KeccakTest(unittest.TestCase):
    def test_empty_digest(self):
        digest = core.keccak256(b"").hex()
        self.assertEqual(
            digest,
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )

    def test_transfer_selector(self):
        digest = core.keccak256(b"transfer(address,uint256)").hex()
        self.assertEqual(digest[:8], "a9059cbb")


class SignatureTest(unittest.TestCase):
    def test_nested_tuple(self):
        entry = {
            "name": "swap",
            "inputs": [
                {
                    "type": "tuple[]",
                    "components": [
                        {"type": "address"},
                        {"type": "tuple", "components": [{"type": "uint256"}, {"type": "bool"}]},
                    ],
                }
            ],
        }
        self.assertEqual(core.canonical_signature(entry), "swap((address,(uint256,bool))[])")

    def test_missing_type_is_rejected(self):
        with self.assertRaises(core.ExtractorError):
            core.canonical_signature({"name": "probe", "inputs": [{"name": "value"}]})


class NormalizeTest(unittest.TestCase):
    def test_records_skip_constructor(self):
        records = core.normalize_abi(TOKEN_ABI)
        self.assertEqual([record["kind"] for record in records], ["function", "event", "error"])
        self.assertEqual(records[0]["selector"], "0xa9059cbb")
        self.assertEqual(len(records[1]["topic"]), 66)
        self.assertEqual(records[2]["selector"], "")

    def test_non_list_document_is_rejected(self):
        with self.assertRaises(core.ExtractorError):
            core.normalize_abi({"abi": "nope"})


class StoreTest(unittest.TestCase):
    def test_roundtrip_replaces_duplicates(self):
        records = core.normalize_abi(TOKEN_ABI)
        with tempfile.TemporaryDirectory() as tmp:
            connection = store.open_store(Path(tmp) / "cache" / "abi.sqlite3")
            try:
                self.assertEqual(store.save_entries(connection, "token.abi.json", records), 3)
                self.assertEqual(store.save_entries(connection, "token.abi.json", records), 3)
                functions = store.select_entries(connection, kind="function")
            finally:
                connection.close()
        self.assertEqual(len(functions), 1)
        self.assertEqual(functions[0]["selector"], "0xa9059cbb")


class CliTest(unittest.TestCase):
    def _write_abi(self, directory):
        path = Path(directory) / "token.abi.json"
        path.write_text(json.dumps(TOKEN_ABI), encoding="utf-8")
        return path

    def test_csv_export_without_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            abi = self._write_abi(tmp)
            destination = Path(tmp) / "out" / "selectors.csv"
            with contextlib.redirect_stdout(io.StringIO()) as buffer:
                self.assertEqual(cli.main([str(abi), "--selectors", "--csv", str(destination)]), 0)
            self.assertIn("0xa9059cbb", buffer.getvalue())
            text = destination.read_text(encoding="utf-8")
            self.assertIn("signature", text)
            self.assertIn("0xa9059cbb", text)

    def test_json_output_uses_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            abi = self._write_abi(tmp)
            database = Path(tmp) / "abi.sqlite3"
            with contextlib.redirect_stdout(io.StringIO()) as buffer:
                code = cli.main([str(abi), "--events", "--json", "--db", str(database)])
            self.assertEqual(code, 0)
            payload = json.loads(buffer.getvalue())
            self.assertEqual(payload[0]["kind"], "event")

    def test_broken_json_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            abi = Path(tmp) / "broken.json"
            abi.write_text("{not json", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main([str(abi)]), 2)


if __name__ == "__main__":
    unittest.main()

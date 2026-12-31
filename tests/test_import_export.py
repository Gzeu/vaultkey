"""Tests for bulk import, external password-manager import, and batch export."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from wallet.core.crypto import decrypt_entry_value
from wallet.core.kdf import derive_key
from wallet.utils.batch_export import (
    _atomic_write,
    export_encrypted,
    export_json_redacted,
    export_markdown,
    export_vault,
)
from wallet.utils.bitwarden_import import (
    ExternalImportResult,
    _detect_format,
    _parse_1password_csv,
    _parse_bitwarden_json,
    _parse_keepass_csv,
    parse_external_export,
)
from wallet.utils.bulk_import import (
    BulkImportResult,
    RawEntry,
    _parse_csv,
    _parse_env,
    _parse_json,
    apply_bulk_import,
    parse_file,
)


# ------------------------------------------------------------------ #
# bulk_import parsers
# ------------------------------------------------------------------ #

class TestBulkParsers:
    def test_parse_env(self) -> None:
        text = '# comment\n\nOPENAI_API_KEY="sk-one"\nANTHROPIC_API_KEY=\'sk-two\'\nINVALID_LINE\nEMPTY=\n'
        rows = _parse_env(text)
        assert [r.name for r in rows] == ["OPENAI_API_KEY", "ANTHROPIC_API_KEY"]
        assert rows[0].value == "sk-one"
        assert rows[0].service == "openai"
        assert rows[1].service == "anthropic"

    def test_parse_json(self) -> None:
        text = json.dumps([
            {"name": "A", "value": "v1", "service": "svc", "tags": "t1,t2",
             "description": "desc", "expires": "2030-01-01"}
        ])
        rows = _parse_json(text)
        assert len(rows) == 1
        assert rows[0].service == "svc"
        assert rows[0].expires == "2030-01-01"

    @pytest.mark.parametrize(
        ("text", "match"),
        [
            ("{bad", "Invalid JSON"),
            ('{"a": 1}', "array"),
            ("[1]", "not an object"),
            ('[{"name": "only-name"}]', "missing required"),
        ],
    )
    def test_parse_json_errors(self, text: str, match: str) -> None:
        with pytest.raises(ValueError, match=match):
            _parse_json(text)

    def test_parse_csv(self) -> None:
        rows = _parse_csv(
            "Name,Value,Service,Tags,Description,Expires\n"
            "Alpha,secret1,openai,prod,my desc,2030-05-05\n"
        )
        assert len(rows) == 1
        assert rows[0].name == "Alpha"
        assert rows[0].tags == "prod"
        assert rows[0].expires == "2030-05-05"

    @pytest.mark.parametrize(
        ("text", "match"),
        [
            ("", "empty"),
            ("foo,bar\na,b", "must have"),
            ("name,value\nonly-name,", "missing 'name' or 'value'"),
        ],
    )
    def test_parse_csv_errors(self, text: str, match: str) -> None:
        with pytest.raises(ValueError, match=match):
            _parse_csv(text)

    def test_parse_file_dispatch(self, tmp_path) -> None:
        (tmp_path / "keys.env").write_text("FOO=bar\n")
        (tmp_path / "keys.json").write_text('[{"name":"A","value":"B"}]')
        (tmp_path / "keys.csv").write_text("name,value\nA,B\n")
        assert len(parse_file(tmp_path / "keys.env")) == 1
        assert len(parse_file(tmp_path / "keys.json")) == 1
        assert len(parse_file(tmp_path / "keys.csv")) == 1
        (tmp_path / ".env.local").write_text("X=Y\n")
        assert len(parse_file(tmp_path / ".env.local")) == 1
        (tmp_path / "keys.txt").write_text("nope")
        with pytest.raises(ValueError, match="Unsupported file type"):
            parse_file(tmp_path / "keys.txt")


class TestApplyBulkImport:
    def test_all_strategies(self, master_key: bytes, empty_payload) -> None:
        payload = empty_payload
        raw = [RawEntry(name="MyKey", value="secret-value", service="svc",
                        tags="alpha, beta", description="desc", expires="2030-01-01")]
        res = apply_bulk_import(raw, payload, master_key, strategy="skip")
        assert isinstance(res, BulkImportResult)
        assert res.total == 1 and res.added == 1
        entry = payload.get_entry("MyKey")
        assert entry is not None
        assert entry.tags == ["alpha", "beta"]
        assert decrypt_entry_value(master_key, entry.id,
                                   bytes.fromhex(entry.nonce_hex),
                                   bytes.fromhex(entry.cipher_hex)) == "secret-value"

        same = [RawEntry(name="MyKey", value="new-value", service="new-svc")]
        assert apply_bulk_import(same, payload, master_key, "skip").skipped == 1
        assert apply_bulk_import(same, payload, master_key, "overwrite").overwritten == 1
        assert payload.get_entry("MyKey").service == "new-svc"
        assert decrypt_entry_value(master_key, entry.id,
                                   bytes.fromhex(entry.nonce_hex),
                                   bytes.fromhex(entry.cipher_hex)) == "new-value"
        r1 = apply_bulk_import(same, payload, master_key, "rename")
        assert r1.renamed == 1
        r2 = apply_bulk_import(same, payload, master_key, "rename")
        assert r2.renamed == 1
        assert payload.get_entry("MyKey_imported_2") is not None

    def test_invalid_name_records_error(self, master_key: bytes, empty_payload) -> None:
        res = apply_bulk_import([RawEntry(name="   ", value="secret")],
                                empty_payload, master_key)
        assert len(res.errors) == 1
        assert "invalid name" in res.errors[0]
        assert res.total == 0


# ------------------------------------------------------------------ #
# bitwarden_import
# ------------------------------------------------------------------ #

class TestBitwardenImport:
    def test_parse_bitwarden_json_all_types(self) -> None:
        data = {
            "folders": [{"id": "f1", "name": "Work Accounts"}],
            "items": [
                {"name": "Login One", "type": 1, "folderId": "f1",
                 "login": {"username": "alice@example.com", "password": "sk-1",
                           "uris": [{"uri": "https://one.example"}],
                           "totp": "JBSWY3DPEHPK3PXP"},
                 "notes": "extra note"},
                {"name": "Secure Note", "type": 2, "notes": "my secret note"},
                {"name": "Empty Login", "type": 1, "login": {"password": ""}},
                {"name": "Credit Card", "type": 3},
                {"name": "Identity", "type": 4},
                {},
            ],
        }
        res = _parse_bitwarden_json(json.dumps(data))
        assert isinstance(res, ExternalImportResult)
        assert res.count == 2
        assert res.entries[0].name == "Login One"
        assert res.entries[0].value == "sk-1"
        assert res.entries[0].tags == "work-accounts"
        assert "username:alice@example.com" in res.entries[0].description
        assert "url:https://one.example" in res.entries[0].description
        assert "totp:JBSWY3DPEHPK3PXP" in res.entries[0].description
        assert "extra note" in res.entries[0].description
        assert res.entries[1].value == "my secret note"
        assert len(res.warnings) == 4

    def test_parse_bitwarden_errors(self) -> None:
        with pytest.raises(ValueError, match="Invalid Bitwarden JSON"):
            _parse_bitwarden_json("not json")
        with pytest.raises(ValueError, match="missing top-level"):
            _parse_bitwarden_json('{"nope": 1}')

    def test_parse_1password_csv(self) -> None:
        text = (
            "Title,Username,Password,URL,Notes,Type\n"
            "One,bob,pw1,https://one.example,note1,Login\n"
            "Secret,,,https://two.example,body of note,Secure Note\n"
            "Empty,,,\n"
        )
        res = _parse_1password_csv(text)
        assert res.count == 2
        assert res.entries[0].description == "username:bob | url:https://one.example | note1"
        assert res.entries[1].value == "body of note"
        assert len(res.warnings) == 1
        with pytest.raises(ValueError, match="empty"):
            _parse_1password_csv("")
        with pytest.raises(ValueError, match="missing required columns"):
            _parse_1password_csv("Title,Other\na,b\n")

    def test_parse_keepass_csv(self) -> None:
        text = (
            "Title,UserName,Password,URL,Notes,Group\n"
            "One,bob,pw1,https://one.example,note1,Work/Prod Folder\n"
            "Empty,bob,,\n"
        )
        res = _parse_keepass_csv(text)
        assert res.count == 1
        assert res.entries[0].tags == "work,prod-folder"
        assert "username:bob" in res.entries[0].description
        assert len(res.warnings) == 1
        with pytest.raises(ValueError, match="empty"):
            _parse_keepass_csv("")
        with pytest.raises(ValueError, match="must have"):
            _parse_keepass_csv("Title,Other\na,b\n")

    def test_detect_format_and_dispatch(self, tmp_path) -> None:
        p_json = tmp_path / "export.json"
        p_json.write_text('{"items": []}')
        assert _detect_format(p_json, '{"items": []}') == "bitwarden"
        assert parse_external_export(p_json).count == 0
        assert parse_external_export(p_json, fmt="bitwarden").count == 0

        p_1p = tmp_path / "1p.csv"
        p_1p.write_text("Title,Username,Password,Type\nA,u,p,Login\n")
        assert _detect_format(p_1p, "Title,Username,Password,Type\n") == "1password"
        assert parse_external_export(p_1p).count == 1

        p_kp = tmp_path / "kp.csv"
        p_kp.write_text("Title,UserName,Password,Group\nA,u,p,Team\n")
        assert _detect_format(p_kp, "Title,UserName,Password,Group\n") == "keepass"
        assert parse_external_export(p_kp, fmt="keepass").count == 1

        p_generic = tmp_path / "generic.csv"
        p_generic.write_text("Title,Notes\nA,B\n")
        assert _detect_format(p_generic, "Title,Notes\n") == "1password"

        p_bad = tmp_path / "bad.txt"
        p_bad.write_text("x")
        with pytest.raises(ValueError, match="Cannot detect format"):
            parse_external_export(p_bad)
        with pytest.raises(ValueError, match="Unknown format"):
            parse_external_export(p_json, fmt="bogus")  # type: ignore[arg-type]
        with pytest.raises(FileNotFoundError):
            parse_external_export(tmp_path / "missing.json")


# ------------------------------------------------------------------ #
# batch_export
# ------------------------------------------------------------------ #

class TestBatchExport:
    def test_atomic_write(self, tmp_path) -> None:
        target = tmp_path / "sub" / "out.txt"
        _atomic_write(target, b"hello")
        assert target.read_bytes() == b"hello"

    def test_export_json_redacted(self, tmp_path, payload_with_keys) -> None:
        payload, _ = payload_with_keys
        out = tmp_path / "redacted.json"
        assert export_json_redacted(payload, out) == 3
        data = json.loads(out.read_text())
        assert data["total_entries"] == 3
        assert "NO secret values" in data["_notice"]
        assert data["entries"][0]["nonce_hex"] == "***REDACTED***"
        assert data["entries"][0]["cipher_hex"] == "***REDACTED***"
        assert isinstance(data["entries"][0]["created_at"], str)
        assert isinstance(data["entries"][0]["status"], str)

    def test_export_markdown(self, tmp_path, payload_with_keys) -> None:
        payload, _ = payload_with_keys
        out = tmp_path / "report.md"
        assert export_markdown(payload, out) == 3
        text = out.read_text()
        assert "# VaultKey Inventory Report" in text
        assert "NO secret key values" in text
        assert "## Summary" in text
        assert "| Active |" in text
        assert "| Expired Key |" in text
        assert export_vault(payload, out, "markdown", include_stats=False) == 3
        assert "## Summary" not in out.read_text()

    def test_export_encrypted(self, tmp_path, payload_with_keys, master_key: bytes) -> None:
        payload, _ = payload_with_keys
        out = tmp_path / "backup.enc"
        with pytest.raises(ValueError, match="at least 8"):
            export_encrypted(payload, master_key, out, "short")
        assert export_vault(payload, out, "encrypted_json",
                            master_key=master_key, export_password="long-export-pass") == 3
        assert out.exists()
        from wallet.core.storage import WalletStorage
        storage = WalletStorage(out, out.parent)
        export_key = derive_key("long-export-pass", storage.read_kdf_params())
        exported = storage.load(export_key)
        assert len(exported["_export_entries_plain"]) == 3
        assert exported["_export_entries_plain"][0]["value"].startswith("sk-test-")

    def test_export_encrypted_decryption_error(self, tmp_path, empty_payload, master_key: bytes) -> None:
        entry = empty_payload.get_entry("nope")
        assert entry is None
        from wallet.models.wallet import APIKeyEntry
        bad = APIKeyEntry(name="Corrupt", service="svc",
                          nonce_hex="00" * 12, cipher_hex="00" * 16)
        empty_payload.add_entry(bad)
        out = tmp_path / "backup.enc"
        assert export_encrypted(empty_payload, master_key, out, "long-export-pass") == 1
        from wallet.core.storage import WalletStorage
        storage = WalletStorage(out, out.parent)
        export_key = derive_key("long-export-pass", storage.read_kdf_params())
        exported = storage.load(export_key)
        assert exported["_export_entries_plain"][0]["value"] == "[DECRYPTION_ERROR]"

    def test_export_vault_validation(self, tmp_path, empty_payload, master_key: bytes) -> None:
        out = tmp_path / "x.json"
        with pytest.raises(ValueError, match="requires master_key"):
            export_vault(empty_payload, out, "encrypted_json")  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="Unknown export format"):
            export_vault(empty_payload, out, "bogus")  # type: ignore[arg-type]
        assert export_vault(empty_payload, out, "json_redacted") == 0

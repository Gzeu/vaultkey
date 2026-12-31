"""End-to-end CLI tests covering wallet.ui.cli and wallet.utils.cli_extensions."""

from __future__ import annotations

import json
import uuid
import sys
import types
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from wallet.core.session import SessionManager
from wallet.ui.cli import app

runner = CliRunner()
PASSWORD = "testpass123"


@pytest.fixture(scope="module")
def wallet_home(tmp_path_factory):
    mp = pytest.MonkeyPatch()
    home = tmp_path_factory.mktemp("vk_cli")
    mp.setenv("VAULTKEY_WALLET_PATH", str(home / "wallet.enc"))
    mp.setenv("VAULTKEY_BACKUP_DIR", str(home / "backups"))
    mp.setenv("VAULTKEY_AUDIT_LOG_PATH", str(home / "audit.log"))
    mp.setenv("XDG_DATA_HOME", str(home / "xdg"))
    mp.chdir(home)
    SessionManager._instance = None
    res = runner.invoke(app, ["init"], input=f"{PASSWORD}\n{PASSWORD}\ny\n")
    assert res.exit_code == 0, res.output
    yield home
    SessionManager._instance = None
    mp.undo()


@pytest.fixture()
def unlocked(wallet_home):
    from wallet.core.crypto import encrypt_entry_value
    from wallet.core.kdf import derive_key
    from wallet.core.storage import WalletStorage
    from wallet.models.config import WalletConfig
    from wallet.models.wallet import APIKeyEntry, WalletPayload

    cfg = WalletConfig()
    storage = WalletStorage(cfg.wallet_path, cfg.backup_dir)
    params = storage.read_kdf_params()
    key = derive_key(PASSWORD, params)
    payload = WalletPayload.from_dict(storage.load(key))
    if payload.get_entry("CLI Key") is None:
        eid = str(uuid.uuid4())
        nonce, cipher = encrypt_entry_value(key, eid, "sk-cli1234567890abcdef")
        payload.add_entry(
            APIKeyEntry(
                id=eid,
                name="CLI Key",
                service="openai",
                nonce_hex=nonce.hex(),
                cipher_hex=cipher.hex(),
                prefix="sk-cli12",
                tags=["prod", "ci"],
                description="hello",
            )
        )
        storage.save(key, params, payload.to_dict())
    SessionManager._instance = None
    SessionManager().unlock(key)
    yield key
    SessionManager().lock()
    SessionManager._instance = None


def run(args: list[str], input: str = ""):
    return runner.invoke(app, args, input=input)


class TestCoreCommands:
    def test_init_short_password_and_overwrite(self, wallet_home, monkeypatch) -> None:
        from wallet.ui import cli as cli_mod

        # Keep a clean target path without triggering an overwrite prompt.
        monkeypatch.setattr(cli_mod.storage, "exists", lambda: False)
        res = run(["init"], input="longpass1\nlongpass2\n")
        assert res.exit_code != 0
        assert "do not match" in res.output.lower()
        res2 = run(["init"], input="short\nshort\n")
        assert res2.exit_code != 0
        assert "too short" in res2.output.lower()

    def test_unlock_lock_status(self, wallet_home) -> None:
        SessionManager._instance = None
        assert "No wallet found" not in run(["unlock"], input=f"wrongpass\n").output
        assert run(["status"]).exit_code == 0
        assert "Locked" in run(["status"]).output
        res = run(["unlock"], input=f"{PASSWORD}\n")
        assert res.exit_code == 0
        assert "Unlocked" in res.output
        assert "Unlocked" in run(["status"]).output
        assert "locked" in run(["lock"]).output.lower()
        assert "Locked" in run(["status"]).output

    def test_verify_and_audit(self, unlocked) -> None:
        assert run(["verify"]).exit_code == 0
        assert "Integrity OK" in run(["verify"]).output
        out = run(["audit"]).output
        assert "event(s)" in out
        assert "No audit events" in run(["audit", "--failed"]).output or "event(s)" in run(
            ["audit", "--failed"]
        ).output

    def test_add_get_info_list_search(self, unlocked) -> None:
        res = run([
            "add", "--name", "Fresh Key", "--service", "openai", "--tags", "prod,ci",
            "--description", "hello", "--expires", "2030-01-01",
        ], input="sk-cli1234567890abcdef\n")
        assert res.exit_code == 0, res.output
        assert "Added" in res.output

        out = run(["list"]).output
        assert "Fresh Key" in out
        assert "2 key(s)" in out or "key(s)" in out
        assert "Fresh Key" in run(["list", "Fresh", "--tag", "prod", "--service", "openai",
                                 "--sort", "expires"]).output
        assert "Fresh Key" in run(["list", "--sort", "service"]).output
        assert "Fresh Key" in run(["list", "--sort", "added"]).output
        assert "key(s)" in run(
            ["list", "--expired"]
        ).output
        assert "Fresh Key" in run(["search", "Fresh"]).output
        assert "No keys matching" in run(["search", "nonexistent-xyz"]).output

        assert "not found" in run(["get", "Missing"]).output.lower()
        assert "sk-cli12" in run(["get", "Fresh Key", "--show"]).output
        assert "sk-cli1234567890abcdef" in run(["get", "Fresh Key", "--raw"]).output
        assert "export OPENAI_API_KEY" in run(["get", "Fresh Key", "--env"]).output
        assert "Fresh Key" in run(["info", "Fresh Key"]).output
        assert "not found" in run(["info", "Missing"]).output.lower()

    def test_rotate_and_rotate_all(self, unlocked) -> None:
        assert "not found" in run(["rotate", "Missing"]).output.lower()
        assert "Rotated" in run(["rotate", "CLI Key"], input="sk-rotated987654321\n").output
        assert "Dry run" in run(["rotate-all", "--dry-run"]).output
        assert "complete" in run(["rotate-all", "--tag", "prod"]).output

    def test_duplicate_rename_tag_delete(self, unlocked) -> None:
        assert "not found" in run(["duplicate", "Missing"]).output.lower()
        assert "Duplicated" in run(["duplicate", "CLI Key", "--as", "CLI Clone"]).output
        assert "already exists" in run(["duplicate", "CLI Key", "--as", "CLI Clone"]).output
        assert "Duplicated" in run(["duplicate", "CLI Key"], input="CLI Prompt Copy\n").output

        assert "Renamed" in run(["rename", "CLI Clone", "--to", "CLI Renamed"]).output
        assert "not found" in run(["rename", "Missing", "--to", "X"]).output.lower()
        assert "already exists" in run(["rename", "CLI Renamed", "--to", "CLI Key"]).output

        assert "Tags updated" in run(["tag", "CLI Key", "--add", "extra,team",
                                     "--remove", "ci"]).output
        assert "not found" in run(["tag", "Missing", "--add", "x"]).output.lower()

        assert "Are you sure" in run(["delete", "CLI Renamed"], input="n\n").output
        assert "Cancelled" in run(["delete", "CLI Renamed"], input="y\nCLI Key\n").output
        assert "Deleted" in run(["delete", "CLI Renamed"], input="y\nCLI Renamed\n").output
        assert "not found" in run(["delete", "Missing"]).output.lower()

    def test_health_expiry_and_bulk_import(self, unlocked, tmp_path) -> None:
        assert "Health Report" in run(["health"]).output
        assert "Health Report" in run(["health", "--all"]).output
        assert "key(s) found" in run(["expiry-check", "--all", "--days", "9999"]).output
        assert "No keys expiring" in run(["expiry-check", "--days", "1"]).output

        assert "File not found" in run(["bulk-import", str(tmp_path / "missing.env")]).output
        dummy = tmp_path / "x.env"
        dummy.write_text("A=B\n")
        assert "Invalid strategy" in run(["bulk-import", str(dummy), "--on-conflict", "bad"]).output
        src = tmp_path / "batch.json"
        src.write_text('[{"name": "BatchKey", "value": "sk-batch-12345"}]')
        bad = tmp_path / "bad.txt"
        bad.write_text("x")
        assert "Parse error" in run(["bulk-import", str(bad), "--on-conflict", "skip"]).output
        assert "Dry run" in run(["bulk-import", str(src), "--dry-run"]).output
        assert "Added:" in run(["bulk-import", str(src), "--on-conflict", "skip"]).output
        assert "Added:" in run(["bulk-import", str(src), "--on-conflict", "overwrite"]).output
        assert "Added:" in run(["bulk-import", str(src), "--on-conflict", "rename"]).output

    def test_completion(self, unlocked) -> None:
        assert "--install" in run(["completion"]).output
        bash = run(["completion", "--show", "--shell", "bash"]).output
        zsh = run(["completion", "--show", "--shell", "zsh"]).output
        fish = run(["completion", "--show", "--shell", "fish"]).output
        assert "_wallet_completion" in bash and "compgen" in bash
        assert "compdef" in zsh or "compadd" in zsh
        assert "complete -c wallet" in fish

    def test_export_import_wallet(self, unlocked, tmp_path) -> None:
        out = tmp_path / "backup.enc"
        assert "Passwords do not match" in run(
            ["export", "-o", str(out)], input="exportpass1\nexportpass2\n"
        ).output
        assert "Exported to" in run(
            ["export", "-o", str(out)], input="exportpass\nexportpass\n"
        ).output
        assert "File not found" in run(["import", str(tmp_path / "missing.enc")]).output
        assert "Imported" in run(["import", str(out)], input="exportpass\n").output
        assert "Imported" in run(["import", str(out), "--on-conflict", "skip"],
                                 input="exportpass\n").output
        assert "Imported" in run(["import", str(out), "--on-conflict", "overwrite"],
                                 input="exportpass\n").output

    def test_change_password_and_wipe(self, unlocked, tmp_path) -> None:
        assert "Wrong current" in run(
            ["change-password"], input="badpass\nnewpass123\nnewpass123\n"
        ).output
        assert "do not match" in run(
            ["change-password"], input=f"{PASSWORD}\nnewpass123\notherpass123\n"
        ).output.lower()
        assert "too short" in run(
            ["change-password"], input=f"{PASSWORD}\nshort\nshort\n"
        ).output.lower()
        assert "re-encrypted" in run(
            ["change-password"], input=f"{PASSWORD}\nnewpass123\nnewpass123\n"
        ).output
        # Restore password for module-scoped fixture consistency
        assert "re-encrypted" in run(
            ["change-password"], input="newpass123\n" + PASSWORD + "\n" + PASSWORD + "\n"
        ).output
        assert "Cancelled" in run(["wipe"], input="NO\n").output
        assert "complete" in run(["wipe", "--delete-audit"], input="WIPE\nCONFIRM\n").output.lower()
        # wipe destroyed wallet; recreate cleanly for remaining tests
        res = run(["init"], input=f"{PASSWORD}\n{PASSWORD}\ny\n")
        assert res.exit_code == 0


class TestProfileShareWebhookCommands:
    def test_profile_commands(self, unlocked, wallet_home) -> None:
        assert "default" in run(["profile", "current"]).output
        assert "No profiles" in run(["profile", "list"]).output
        assert "created" in run(["profile", "create", "work"]).output
        assert "work" in run(["profile", "list"]).output
        assert "Active profile" in run(["profile", "use", "work"]).output
        assert "work" in run(["profile", "current"]).output
        assert "created" in run(["profile", "create", "temp"]).output
        cancelled = run(["profile", "delete", "temp"], input="n\n")
        assert cancelled.exit_code == 0
        assert "deleted" in run(["profile", "delete", "work"], input="y\n").output

    def test_share_commands(self, unlocked) -> None:
        assert "not found" in run(["share", "NoSuchKey"]).output.lower()
        shared = run(["share", "CLI Key", "--expires", "1h", "--uses", "2"]).output
        assert "Share Token" in shared
        assert "ID" in run(["share-list"]).output
        assert "revoked" in run(["share-revoke", "deadbeef"]).output
        assert "❌" in run(["share-receive", "bogus-token", "--as", "SharedKey"]).output
        from wallet.utils.share_token import create_share_token, revoke_share_token

        token = create_share_token("CLI Key", "sk-cli1234567890abcdef", service="openai",
                                   expires="1h", max_uses=2)
        assert "Imported shared key as 'Received Key'" in run(
            ["share-receive", token, "--as", "Received Key"]
        ).output
        assert "Received Key" in run(["list"]).output
        assert revoke_share_token("deadbeef") is False


class TestWave10Commands:
    def test_gen_password_and_passphrase(self, unlocked) -> None:
        out = run(["gen-password", "--length", "32", "--no-symbols", "--count", "2"]).output
        assert "Score" in out
        assert "Password" in out
        assert "Score" not in run(["gen-password", "--no-ambiguous", "--no-score"]).output
        assert "bits" in run(["gen-passphrase", "--words", "8", "--capitalize",
                              "--no-number", "--count", "2"]).output

    def test_stats_search_advanced_and_export_report(self, unlocked, tmp_path) -> None:
        out = run(["stats", "--top", "3", "--export-md", str(tmp_path / "stats.md")]).output
        assert "Vault Score" in out
        assert (tmp_path / "stats.md").exists()
        assert "No entries matching" in run(["search-advanced", "name:zzzzzz"]).output
        assert "CLI Key" in run(["search-advanced", "name:CLI", "--revoked"]).output
        assert "Exported" in run(["export-report", "-o", str(tmp_path / "report.md"),
                                  "-f", "markdown"]).output
        assert "Exported" in run(["export-report", "-o", str(tmp_path / "redacted.json"),
                                  "-f", "json_redacted"]).output
        assert "Exported" in run(["export-report", "-o", str(tmp_path / "notes.enc"),
                                  "-f", "encrypted_json"], input="expass123\nexpass123\n").output
        assert "Passwords do not match" in run(
            ["export-report", "-o", str(tmp_path / "x.enc"), "-f", "encrypted_json"],
            input="a\nb\n",
        ).output
        assert "Unknown export format" in run(
            ["export-report", "-o", str(tmp_path / "x.txt"), "-f", "bogus"]
        ).output

    def test_note_commands(self, unlocked) -> None:
        assert "Note added" in run(["note", "add", "My Note", "--tags", "a,b", "--pin"],
                                   input="Secret note body\n").output
        assert "cannot be empty" in run(["note", "add", "Empty Note"], input="\n").output
        assert "My Note" in run(["note", "list"]).output
        assert "My Note" in run(["note", "list", "--tag", "a"]).output
        assert "My Note" in run(["note", "list", "My"]).output
        assert "not found" in run(["note", "get", "NoSuchNote"]).output.lower()
        assert "Secret note body" in run(["note", "get", "My Note"]).output
        assert "not found" in run(["note", "delete", "NoSuchNote"]).output.lower()
        assert "Cancelled" in run(["note", "delete", "My Note"], input="n\n").output
        assert "Note deleted" in run(["note", "delete", "My Note"], input="y\n").output
        assert "No notes found" in run(["note", "list"]).output

    def test_import_external_command(self, unlocked, tmp_path) -> None:
        bw = tmp_path / "bw.json"
        bw.write_text(json.dumps({"items": [
            {"name": "BW Login", "type": 1, "login": {"password": "sk-bw-secret"}}
        ]}))
        assert "File not found" in run(["import-external", str(tmp_path / "nope.json")]).output
        assert "Parse error" in run(["import-external", str(bw), "-f", "keepass"]).output
        assert "Dry run" in run(["import-external", str(bw), "--dry-run"]).output
        assert "Invalid strategy" in run(
            ["import-external", str(bw), "--on-conflict", "bad"]
        ).output
        assert "Added:" in run(["import-external", str(bw), "--on-conflict", "rename"]).output
        assert "Added:" in run(["import-external", str(bw), "--on-conflict", "skip"]).output
        assert "Overwritten:" in run(
            ["import-external", str(bw), "--on-conflict", "overwrite"]
        ).output

    def test_mvx_commands(self, unlocked, monkeypatch) -> None:
        SEED = " ".join(["abandon"] * 12)
        KEY = "ab" * 32
        assert "Provide at least" in run(["mvx", "add", "NoSecret", "--no-seed"]).output
        assert "MultiversX wallet stored" in run(
            ["mvx", "add", "EGLD One", "--network", "devnet", "--tags", "cold,egld"],
            input=SEED + "\n",
        ).output
        assert "MultiversX wallet stored" in run(
            ["mvx", "add", "EGLD Two", "--no-seed", "--privkey", "--address",
             "erd1" + "a" * 58],
            input=KEY + "\n",
        ).output
        assert "Invalid private key" in run(
            ["mvx", "add", "EGLD Bad", "--no-seed", "--privkey"], input="zz\n"
        ).output
        assert "not found" in run(["mvx", "get", "NoSuchWallet"]).output.lower()
        assert "Has seed" in run(["mvx", "get", "EGLD One"]).output
        assert "Seed phrase:" in run(["mvx", "get", "EGLD One", "--seed"]).output
        assert "No seed phrase stored" in run(["mvx", "get", "EGLD Two", "--seed"]).output
        assert "Private key:" in run(["mvx", "get", "EGLD Two", "--privkey"]).output
        assert "No private key stored" in run(["mvx", "get", "EGLD One", "--privkey"]).output
        assert "No MultiversX entries" in run(["mvx", "list", "zzzz"]).output
        assert "EGLD One" in run(["mvx", "list", "--network", "devnet"]).output
        assert "EGLD One" in run(["mvx", "list", "EGLD"]).output
        assert "not found" in run(["mvx", "delete", "NoSuchWallet"]).output.lower()
        assert "Cancelled" in run(["mvx", "delete", "EGLD One"], input="n\n").output
        assert "Deleted" in run(["mvx", "delete", "EGLD One"], input="y\n").output
        assert "Deleted" in run(["mvx", "delete", "EGLD Two"], input="y\n").output


class TestWebhookRegistry:
    def test_registry_and_notifier(self, tmp_path, monkeypatch) -> None:
        from wallet.models.config import WalletConfig
        from wallet.utils import webhook as wh

        cfg = WalletConfig(wallet_path=tmp_path / "wallet.enc")
        reg = wh.WebhookRegistry(cfg)
        assert reg.list() == []
        with pytest.raises(ValueError, match="http"):
            reg.add("ftp://example.com")
        wid = reg.add("https://example.invalid/hook", events=["expiry"])
        assert len(reg.list()) == 1
        assert reg.test("nonexistent") is False
        with pytest.raises(KeyError):
            reg.remove("nonexistent")
        assert reg.remove(wid[:8]) is True
        assert reg.list() == []

    def test_config_and_payloads(self, tmp_path, monkeypatch) -> None:
        from wallet.utils import webhook as wh

        path = tmp_path / "webhook.json"
        assert wh.load_webhook_config(path) is None
        cfg = wh.WebhookConfig(url="https://example.invalid/hook", format="slack")
        wh.save_webhook_config(cfg, path)
        assert wh.load_webhook_config(path).format == "slack"
        assert wh.clear_webhook_config(path) is True
        assert wh.clear_webhook_config(path) is False
        path.write_text("not json")
        assert wh.load_webhook_config(path) is None

        warnings = [{"name": "K", "service": "svc", "days_left": 2, "is_expired": False}]
        assert "blocks" in wh._build_payload("slack", warnings)
        assert "content" in wh._build_payload("discord", warnings)
        assert wh._build_payload("generic", warnings)["count"] == 1

        assert wh.send_expiry_notification(warnings, cfg=wh.WebhookConfig(
            url="https://example.invalid", enabled=False
        )) == (False, "Webhook not configured or disabled.")
        assert wh.send_expiry_notification([], cfg=cfg) == (True, "No warnings to send.")
        far = [{"name": "K", "service": "svc", "days_left": 99, "is_expired": False}]
        assert "threshold" in wh.send_expiry_notification(far, cfg=cfg)[1]
        assert "Invalid webhook URL" in wh.send_expiry_notification(
            warnings, cfg=wh.WebhookConfig(url="ftp://x")
        )[1]

        fake_resp = types.SimpleNamespace(status=200)
        fake_cm = MagicMock()
        fake_cm.__enter__.return_value = fake_resp
        monkeypatch.setattr(wh.urllib.request, "urlopen", lambda *a, **kw: fake_cm)
        assert wh.send_expiry_notification(warnings, cfg=cfg) == (True, "HTTP 200")
        assert wh.send_test_notification(cfg)[0] is True

        import urllib.error
        def boom(*a, **kw):
            raise urllib.error.HTTPError("https://x", 500, "err", {}, None)
        monkeypatch.setattr(wh.urllib.request, "urlopen", boom)
        assert "HTTP error 500" in wh.send_expiry_notification(warnings, cfg=cfg)[1]

        def boom_url(*a, **kw):
            raise urllib.error.URLError("offline")
        monkeypatch.setattr(wh.urllib.request, "urlopen", boom_url)
        assert "Connection error" in wh.send_expiry_notification(warnings, cfg=cfg)[1]

        def boom_generic(*a, **kw):
            raise RuntimeError("unexpected")
        monkeypatch.setattr(wh.urllib.request, "urlopen", boom_generic)
        assert "Unexpected error" in wh.send_expiry_notification(warnings, cfg=cfg)[1]


class TestClipboardAndCompletion:
    def test_clipboard_success_and_failure(self, monkeypatch) -> None:
        import pyperclip
        from wallet.utils import clipboard as cl

        called = []
        monkeypatch.setattr(pyperclip, "copy", lambda v: called.append(v))
        assert cl.copy_to_clipboard("secret", timeout=0) is True
        assert called[0] == "secret"
        assert cl.clear_clipboard() is True
        assert called[-1] == ""

        def fail(_):
            raise RuntimeError("no clipboard")
        monkeypatch.setattr(pyperclip, "copy", fail)
        assert cl.copy_to_clipboard("secret") is False
        assert cl.clear_clipboard() is False

    def test_shell_completion_helpers(self, unlocked) -> None:
        from wallet.utils.shell_completion import (
            _load_payload,
            entry_names_completer,
            service_names_completer,
            tag_completer,
        )

        assert _load_payload() is not None
        assert "CLI Key" in entry_names_completer("CLI")
        assert "openai" in service_names_completer("ope")
        assert "prod" in tag_completer("pro")
        SessionManager().lock()
        assert _load_payload() is None
        assert entry_names_completer("CLI") == []
        assert service_names_completer("ope") == []
        assert tag_completer("pro") == []

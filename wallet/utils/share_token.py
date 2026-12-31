"""
share_token.py — Per-entry encrypted share tokens for VaultKey.

Wave 9 addition.

Allows a user to export a single API key as a self-contained encrypted blob
(a "share token") that can be transferred securely to another person or
machine. The recipient imports it with `wallet share import <token_file>`.

Security model:
  - Token is encrypted with AES-256-GCM using a key derived from a
    one-time passphrase via Argon2id (same parameters as the main wallet).
  - The plaintext never touches disk; decryption happens in memory.
  - Token includes the entry metadata (name, service, tags, description,
    expiry) plus the raw API key value — re-encrypted under the share key.
  - Token is a base64-encoded JSON envelope (portable, pasteable).
  - Token format version is included to allow future migration.

Usage:
    wallet share export <name>  → prompts for passphrase, writes token file
    wallet share import <file>  → prompts for passphrase, adds entry to wallet
"""

from __future__ import annotations

import base64
import json
import os
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from wallet.core.kdf import KDFParams, derive_key

_TOKEN_VERSION = "vk-share-v1"  # noqa: S105 -- format identifier, not a credential  # noqa: S105 -- format identifier, not a credential


# ------------------------------------------------------------------ #
# Public API
# ------------------------------------------------------------------ #


def export_share_token(
    entry_name: str,
    entry_service: str,
    entry_tags: list[str],
    entry_description: str | None,
    entry_expires_at: datetime | None,
    raw_value: str,
    passphrase: str,
) -> str:
    """Encrypt an entry into a portable share token string.

    Args:
        entry_*:    Metadata fields of the APIKeyEntry.
        raw_value:  Plaintext API key value (already decrypted from the wallet).
        passphrase: One-time passphrase the recipient must know.

    Returns:
        A base64-encoded JSON string suitable for saving to a .vkshare file.
    """
    params = KDFParams.generate()
    share_key = derive_key(passphrase, params)

    payload = json.dumps(
        {
            "name": entry_name,
            "service": entry_service,
            "tags": entry_tags,
            "description": entry_description,
            "expires_at": entry_expires_at.isoformat() if entry_expires_at else None,
            "value": raw_value,
        },
        ensure_ascii=False,
    ).encode()

    nonce = os.urandom(12)
    cipher_bytes = AESGCM(share_key).encrypt(nonce, payload, None)

    envelope = {
        "version": _TOKEN_VERSION,
        "kdf": {
            "salt_hex": params.salt.hex(),
            "time_cost": params.time_cost,
            "memory_cost": params.memory_cost,
            "parallelism": params.parallelism,
            "hash_len": params.hash_len,
        },
        "nonce_hex": nonce.hex(),
        "cipher_b64": base64.b64encode(cipher_bytes).decode(),
        "created_at": datetime.now(UTC).isoformat(),
    }

    return base64.b64encode(json.dumps(envelope, ensure_ascii=False).encode()).decode()


def import_share_token(token_str: str, passphrase: str) -> dict:
    """Decrypt a share token and return the entry metadata + value.

    Args:
        token_str:  Base64-encoded share token (from export_share_token).
        passphrase: Passphrase used during export.

    Returns:
        Dict with keys: name, service, tags, description, expires_at, value.

    Raises:
        ValueError: On format errors, version mismatch, or wrong passphrase.
    """
    try:
        raw_json = base64.b64decode(token_str.strip())
        envelope = json.loads(raw_json)
    except Exception as exc:
        raise ValueError(f"Invalid share token format: {exc}") from exc

    if envelope.get("version") != _TOKEN_VERSION:
        raise ValueError(f"Unsupported token version: {envelope.get('version')!r}")

    kdf_data = envelope["kdf"]
    params = KDFParams(
        salt_hex=kdf_data["salt_hex"],
        time_cost=kdf_data["time_cost"],
        memory_cost=kdf_data["memory_cost"],
        parallelism=kdf_data["parallelism"],
        hash_len=kdf_data["hash_len"],
    )
    share_key = derive_key(passphrase, params)

    nonce = bytes.fromhex(envelope["nonce_hex"])
    cipher_bytes = base64.b64decode(envelope["cipher_b64"])

    try:
        plaintext = AESGCM(share_key).decrypt(nonce, cipher_bytes, None)
    except Exception as exc:
        raise ValueError("Decryption failed — wrong passphrase or corrupted token.") from exc

    data = json.loads(plaintext.decode())
    return cast("dict", data)


def write_token_file(token_str: str, path: Path) -> None:
    """Write a share token to a .vkshare file."""
    path.write_text(token_str, encoding="utf-8")


def read_token_file(path: Path) -> str:
    """Read a share token from a .vkshare file."""
    if not path.exists():
        raise FileNotFoundError(f"Token file not found: {path}")
    return path.read_text(encoding="utf-8").strip()


_BEARER_VERSION = "vk-share-bearer-v1"


def _registry_path() -> Path:
    raw = os.environ.get("VAULTKEY_WALLET_PATH", "")
    base = Path(raw).parent if raw else Path.home() / ".vaultkey"
    return base / "share_tokens.json"


def _load_registry() -> dict[str, dict]:
    path = _registry_path()
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return cast("dict[str, dict]", data if isinstance(data, dict) else {})
    except (OSError, json.JSONDecodeError):
        return {}


def _save_registry(registry: dict[str, dict]) -> None:
    path = _registry_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(registry, indent=2), encoding="utf-8")


def _expires_at(expires: str) -> datetime:
    text = str(expires or "24h").strip().lower()
    if text.endswith("h"):
        return datetime.now(UTC) + timedelta(hours=int(text[:-1] or 24))
    if text.endswith("d"):
        return datetime.now(UTC) + timedelta(days=int(text[:-1] or 7))
    return datetime.now(UTC) + timedelta(hours=24)


def create_share_token(
    key_name: str,
    key_value: str,
    *,
    service: str = "",
    expires: str = "24h",
    max_uses: int = 1,
    tags: str = "",
    description: str = "",
) -> str:
    """Create an encrypted bearer token for sharing one key (CLI `wallet share`)."""
    token_id = uuid.uuid4().hex
    raw_key = os.urandom(32)
    plaintext = json.dumps(
        {
            "key_name": key_name,
            "key_value": key_value,
            "service": service,
            "tags": tags,
            "description": description,
        },
        ensure_ascii=False,
    ).encode()
    nonce = os.urandom(12)
    cipher_bytes = AESGCM(raw_key).encrypt(nonce, plaintext, token_id.encode())
    expiry = _expires_at(expires)
    envelope = {
        "version": _BEARER_VERSION,
        "id": token_id,
        "key_b64": base64.b64encode(raw_key).decode(),
        "nonce_hex": nonce.hex(),
        "cipher_b64": base64.b64encode(cipher_bytes).decode(),
        "key_name": key_name,
        "expires": expiry.isoformat(),
        "uses_left": max(1, int(max_uses)),
    }
    registry = _load_registry()
    registry[token_id] = {
        "id": token_id,
        "key_name": key_name,
        "expires": expiry.isoformat(),
        "uses_left": max(1, int(max_uses)),
        "revoked": False,
    }
    _save_registry(registry)
    return base64.urlsafe_b64encode(json.dumps(envelope, ensure_ascii=False).encode()).decode()


def redeem_share_token(token_str: str) -> dict:
    """Decrypt a bearer token and consume one redemption (CLI `wallet share-receive`)."""
    try:
        envelope = json.loads(base64.urlsafe_b64decode(token_str.strip()))
    except Exception as exc:
        raise ValueError("Invalid share token format.") from exc
    if envelope.get("version") != _BEARER_VERSION:
        raise ValueError("Unsupported or invalid share token.")
    token_id = str(envelope.get("id", ""))
    registry = _load_registry()
    entry = registry.get(token_id)
    if not entry or entry.get("revoked"):
        raise ValueError("Share token is unknown or has been revoked.")
    if datetime.fromisoformat(entry["expires"]) <= datetime.now(UTC):
        raise ValueError("Share token has expired.")
    if int(entry.get("uses_left", 0)) < 1:
        raise ValueError("Share token has no remaining uses.")
    try:
        raw_key = base64.b64decode(envelope["key_b64"])
        plaintext = AESGCM(raw_key).decrypt(
            bytes.fromhex(envelope["nonce_hex"]),
            base64.b64decode(envelope["cipher_b64"]),
            token_id.encode(),
        )
    except Exception as exc:
        raise ValueError("Share token decryption failed.") from exc
    entry["uses_left"] = int(entry["uses_left"]) - 1
    _save_registry(registry)
    return cast("dict", json.loads(plaintext.decode()))


def list_share_tokens() -> list[dict]:
    """List active (non-revoked, unexpired) outbound share tokens."""
    now = datetime.now(UTC)
    result: list[dict] = []
    for entry in _load_registry().values():
        if entry.get("revoked") or datetime.fromisoformat(entry["expires"]) <= now:
            continue
        result.append(
            {
                "id": entry["id"],
                "key_name": entry["key_name"],
                "expires": entry["expires"],
                "uses_left": entry["uses_left"],
            }
        )
    return result


def revoke_share_token(token_id: str) -> bool:
    """Revoke an outbound share token by ID (or ID prefix)."""
    registry = _load_registry()
    found = False
    for tid, entry in registry.items():
        if tid.startswith(token_id):
            entry["revoked"] = True
            found = True
    if found:
        _save_registry(registry)
    return found

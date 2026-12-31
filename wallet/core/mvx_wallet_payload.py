"""
mvx_wallet_payload.py — WalletPayload mixin for MultiversX entries.

This module provides a drop-in dict extension that adds `mvx_keys` to any
WalletPayload instance loaded from disk, keeping MultiversX entries stored
alongside API key entries in the same encrypted wallet file.

Integration pattern (in session / CLI code):

    payload = WalletPayload.from_dict(data)
    mvx = MvxPayloadMixin(payload)        # wraps existing payload
    mvx.add_mvx_entry(entry)              # stores in payload.mvx_keys
    storage.save(key, params, payload.to_dict())

The `mvx_keys` field is backward-compatible: wallets created before this
module was added will simply have an empty `mvx_keys` dict on load.

Design decisions:
- MvxKeyEntry is stored as a plain dict in the JSON payload (model_dump),
  same as APIKeyEntry. It is re-hydrated into MvxKeyEntry on access.
- All mutating methods call payload.touch() to update modified_at.
- The mixin does NOT subclass WalletPayload to avoid Pydantic conflicts.
  It wraps the payload and delegates to it.
"""

from __future__ import annotations

import uuid
from typing import Any

from wallet.core.mvx import MvxKeyEntry
from wallet.models.wallet import WalletPayload


class MvxPayloadMixin:
    """
    Wraps a WalletPayload to add MultiversX key management.

    Usage:
        payload = WalletPayload.from_dict(data)
        mvx = MvxPayloadMixin(payload)
        entry = store_mvx_entry(master_key, label="My EGLD", seed_phrase="...")
        mvx.add_mvx_entry(entry)
        data = payload.to_dict()  # includes mvx_keys automatically
    """

    def __init__(self, payload: WalletPayload) -> None:
        self._payload = payload
        # Ensure mvx_keys is a dict on the underlying model (declared field)
        if not isinstance(getattr(payload, "mvx_keys", None), dict):
            payload.mvx_keys = {}

    @property
    def mvx_keys(self) -> dict[str, MvxKeyEntry]:
        """Live dict of MvxKeyEntry objects, keyed by entry.id."""
        raw = getattr(self._payload, "mvx_keys", {})
        # Hydrate raw dicts back to MvxKeyEntry if needed
        hydrated: dict[str, MvxKeyEntry] = {}
        for k, v in raw.items():
            if isinstance(v, MvxKeyEntry):
                hydrated[k] = v
            elif isinstance(v, dict):
                hydrated[k] = MvxKeyEntry.model_validate(v)
        return hydrated

    def add_mvx_entry(self, entry: MvxKeyEntry) -> None:
        """Add a MultiversX key entry to the payload."""
        keys = self.mvx_keys
        keys[entry.id] = entry
        self._payload.mvx_keys = keys
        self._payload.touch()

    def get_mvx_entry(self, label_or_id: str) -> MvxKeyEntry | None:
        """
        Look up an entry by exact ID or case-insensitive label.

        Returns None if not found.
        """
        keys = self.mvx_keys
        if label_or_id in keys:
            return keys[label_or_id]
        needle = label_or_id.lower()
        for entry in keys.values():
            if entry.label.lower() == needle:
                return entry
        return None

    def delete_mvx_entry(self, label_or_id: str) -> bool:
        """
        Delete a MultiversX entry by ID or label.

        Returns True if deleted, False if not found.
        """
        entry = self.get_mvx_entry(label_or_id)
        if entry is None:
            return False
        keys = self.mvx_keys
        del keys[entry.id]
        self._payload.mvx_keys = keys
        self._payload.touch()
        return True

    def search_mvx(
        self,
        query: str = "",
        tag: str = "",
        network: str = "",
    ) -> list[MvxKeyEntry]:
        """
        Filter MultiversX entries by query, tag, or network.

        Args:
            query:   Substring match on label, address, description.
            tag:     Exact tag match.
            network: 'mainnet' | 'devnet' | 'testnet'.

        Returns:
            Filtered list sorted by label.
        """
        results = list(self.mvx_keys.values())

        if query:
            q = query.lower()
            results = [
                e
                for e in results
                if q in e.label.lower()
                or (e.address and q in e.address.lower())
                or (e.description and q in e.description.lower())
            ]

        if tag:
            t = tag.lower()
            results = [e for e in results if t in e.tags]

        if network:
            results = [e for e in results if e.network == network.lower()]

        return sorted(results, key=lambda e: e.label.lower())

    def to_dict_with_mvx(self) -> dict:
        """
        Serialize the full payload including mvx_keys.

        Use this instead of payload.to_dict() when MVX entries are present.
        """
        base = self._payload.to_dict()
        base["mvx_keys"] = {k: v.model_dump(mode="json") for k, v in self.mvx_keys.items()}
        return base


class _CompatMvxEntry:
    """Lightweight MultiversX entry for the legacy MvxWalletPayload API."""

    def __init__(self, **fields: Any) -> None:
        self.id: str = str(fields.pop("id", "") or uuid.uuid4())
        self.label: str = str(fields.pop("label", ""))
        self.address: str | None = fields.pop("address", None)
        self.description: str | None = fields.pop("description", None)
        self.tags: list[str] = list(fields.pop("tags", []) or [])
        for key, value in fields.items():
            setattr(self, key, value)

    def model_dump(self, mode: str = "json") -> dict[str, Any]:
        return dict(vars(self))


class MvxWalletPayload:
    """
    Standalone MultiversX payload with the original Wave 11 API.

    Retained for backward compatibility with wallet files and callers using
    MvxWalletPayload() directly; new code should prefer MvxPayloadMixin wrapping
    WalletPayload so MVX entries share the main encrypted wallet.
    """

    def __init__(self, payload: WalletPayload | None = None) -> None:
        self._payload = payload
        self.mvx_keys: dict[str, _CompatMvxEntry] = {}

    def add_mvx_entry(self, *args: Any, **kwargs: Any) -> str:
        if args and isinstance(args[0], _CompatMvxEntry):
            entry = args[0]
        else:
            fields = dict(kwargs)
            if args:
                fields["address"] = args[0]
            if len(args) > 1:
                fields["label"] = args[1]
            entry = _CompatMvxEntry(**fields)
        self.mvx_keys[entry.id] = entry
        if self._payload is not None:
            self._payload.touch()
        return entry.id

    def get_mvx_entry(self, label_or_id: str) -> _CompatMvxEntry | None:
        if label_or_id in self.mvx_keys:
            return self.mvx_keys[label_or_id]
        needle = label_or_id.lower()
        for entry in self.mvx_keys.values():
            if entry.label.lower() == needle:
                return entry
        return None

    def delete_mvx_entry(self, label_or_id: str) -> bool:
        entry = self.get_mvx_entry(label_or_id)
        if entry is None:
            return False
        del self.mvx_keys[entry.id]
        if self._payload is not None:
            self._payload.touch()
        return True

    def search_mvx(self, query: str = "") -> list[_CompatMvxEntry]:
        if not query:
            return list(self.mvx_keys.values())
        q = query.lower()
        return [
            e
            for e in self.mvx_keys.values()
            if q in e.label.lower()
            or (e.address and q in e.address.lower())
            or (e.description and q in e.description.lower())
        ]

    def to_dict_with_mvx(self) -> dict[str, Any]:
        data = self._payload.to_dict() if self._payload is not None else {}
        data["mvx_keys"] = {k: v.model_dump() for k, v in self.mvx_keys.items()}
        return data

    def to_dict(self) -> dict[str, Any]:
        return self.to_dict_with_mvx()

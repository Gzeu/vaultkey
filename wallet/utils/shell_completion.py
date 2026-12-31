"""
shell_completion.py — Dynamic shell completion helpers for VaultKey CLI.

Used by Typer's completion machinery via the `--install-completion` flag.
Also exposes `entry_names_completer` and `service_names_completer` so that
CLI commands which accept <name> or <service> arguments get live tab-completion
from the current (unlocked) wallet.

Usage in cli.py:
    from wallet.utils.shell_completion import entry_names_completer

    @app.command()
    def get(name: str = typer.Argument(..., autocompletion=entry_names_completer)):
        ...
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any


def _load_payload() -> Any | None:
    """Try to load the wallet payload via the live session. Returns None on failure."""
    try:
        from wallet.core.session import SessionManager
        from wallet.core.storage import WalletStorage
        from wallet.models.config import WalletConfig
        from wallet.models.wallet import WalletPayload

        cfg = WalletConfig()
        session = SessionManager()
        key = session.get_key()  # raises if locked
        storage = WalletStorage(cfg.wallet_path, cfg.backup_dir)
        data = storage.load(key)
        return WalletPayload.from_dict(data)
    except Exception:
        return None


def entry_names_completer(incomplete: str) -> list[str]:
    """Return entry names starting with *incomplete* for shell completion."""
    payload = _load_payload()
    if payload is None:
        return []
    return [e.name for e in payload.entries if e.name.lower().startswith(incomplete.lower())]


def service_names_completer(incomplete: str) -> list[str]:
    """Return unique service names starting with *incomplete*."""
    payload = _load_payload()
    if payload is None:
        return []
    seen: set[str] = set()
    result: list[str] = []
    for e in payload.entries:
        svc = e.service or ""
        if svc and svc.lower().startswith(incomplete.lower()) and svc not in seen:
            seen.add(svc)
            result.append(svc)
    return result


def tag_completer(incomplete: str) -> list[str]:
    """Return unique tags starting with *incomplete*."""
    payload = _load_payload()
    if payload is None:
        return []
    seen: set[str] = set()
    result: list[str] = []
    for e in payload.entries:
        for tag in e.tags:
            if tag.lower().startswith(incomplete.lower()) and tag not in seen:
                seen.add(tag)
                result.append(tag)
    return result


_SHELL_NAMES = {"bash", "zsh", "fish"}


def _detect_shell() -> str:
    shell = os.environ.get("SHELL", "")
    name = Path(shell).name.lower() if shell else "bash"
    return name if name in _SHELL_NAMES else "bash"


def get_completion_script(shell: str | None = None) -> str:
    """Return a shell completion script for bash, zsh, or fish."""
    name = (shell or _detect_shell()).lower()
    if name not in _SHELL_NAMES:
        raise ValueError(
            f"Unsupported shell '{name}'. Use one of: {', '.join(sorted(_SHELL_NAMES))}."
        )
    if name == "fish":
        return "complete -c wallet -f -a '(wallet list --raw)'\n"
    if name == "zsh":
        return (
            "#compdef wallet\n"
            "_wallet() {\n"
            "    local -a cmds\n"
            "    cmds=(add get list delete search rotate health stats)\n"
            "    _describe 'command' cmds\n"
            "}\n"
            "compdef _wallet wallet\n"
        )
    return (
        "_wallet_completion() {\n"
        '    local cur="${COMP_WORDS[COMP_CWORD]}"\n'
        '    COMPREPLY=( $(compgen -W "add get list delete search" -- "${cur}") )\n'
        "}\n"
        "complete -F _wallet_completion wallet\n"
    )


def install_completion(shell: str | None = None) -> Path:
    """Install the completion script into the user's shell completion directory."""
    name = (shell or _detect_shell()).lower()
    script = get_completion_script(name)
    home = Path.home()
    if name == "fish":
        target = home / ".config" / "fish" / "completions" / "wallet.fish"
    elif name == "zsh":
        target = home / ".zfunc" / "_wallet"
    else:
        target = home / ".bash_completion.d" / "wallet"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(script, encoding="utf-8")
    return target

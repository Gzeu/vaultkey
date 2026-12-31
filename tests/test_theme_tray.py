"""Tests for wallet.ui.theme and wallet.ui.tray (cross-platform with fakes)."""

from __future__ import annotations

import importlib
import os
import sys
import types
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import wallet.ui.theme as theme_mod
from wallet.ui.theme import ThemeManager, ThemeMode


class TestThemeManager:
    def test_default_and_persistence(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        monkeypatch.setenv("APPDATA", str(tmp_path))
        monkeypatch.setattr(Path, "home", lambda: tmp_path)
        mgr = ThemeManager()
        assert mgr.mode == ThemeMode.AUTO
        assert mgr._config_dir == tmp_path / "vaultkey"

        mgr.set(ThemeMode.LIGHT)
        assert mgr.mode == ThemeMode.LIGHT
        assert mgr.effective_mode == ThemeMode.LIGHT
        assert mgr.palette()["bg"] == "#f7f6f2"
        assert (tmp_path / "vaultkey" / "theme").read_text() == "light"

        restored = ThemeManager(tmp_path / "vaultkey")
        assert restored.mode == ThemeMode.LIGHT
        assert restored.palette() == theme_mod._PALETTE_LIGHT
        restored.set(ThemeMode.DARK, persist=False)
        assert restored.palette() == theme_mod._PALETTE_DARK
        assert (tmp_path / "vaultkey" / "theme").read_text() == "light"

    def test_invalid_persisted_theme(self, tmp_path) -> None:
        (tmp_path / "theme").write_text("not-a-theme")
        assert ThemeManager(tmp_path).mode == ThemeMode.AUTO

    def test_persist_error_is_swallowed(self, tmp_path) -> None:
        mgr = ThemeManager(tmp_path / "missing" / "deep")
        mgr.set(ThemeMode.DARK, persist=False)
        mgr._config_dir = tmp_path
        mgr._theme_file = tmp_path / "sub" / "theme"
        # Creating the directory succeeds here; make write_text fail via directory target
        (tmp_path / "sub" / "theme").mkdir(parents=True)
        mgr.set(ThemeMode.LIGHT)  # should log warning, not raise

    def test_apply_to_cli_and_tui_and_gui(self, tmp_path, monkeypatch) -> None:
        mgr = ThemeManager(tmp_path)
        mgr.set(ThemeMode.DARK)
        rt = mgr.apply_to_cli()
        assert rt is not None
        assert rt.styles["success"].color.name == "#6daa45"
        pal = mgr.apply_to_tui()
        assert pal == theme_mod._PALETTE_DARK
        assert os.environ["VAULTKEY_THEME"] == "dark"
        assert os.environ["TEXTUAL_THEME"] == "dark"
        mgr.apply_to_gui()  # customtkinter may be absent; must not raise
        assert os.environ["VAULTKEY_THEME"] == "dark"

    def test_effective_mode_auto_branches(self, tmp_path, monkeypatch) -> None:
        mgr = ThemeManager(tmp_path)
        monkeypatch.setattr(theme_mod.platform, "system", lambda: "Linux")
        monkeypatch.setattr(theme_mod.shutil, "which", lambda n: "/usr/bin/gsettings")
        monkeypatch.setattr("subprocess.run", lambda *a, **kw: (_ for _ in ()).throw(OSError("no display")))
        monkeypatch.delenv("GTK_THEME", raising=False)
        monkeypatch.delenv("KDE_SESSION_VERSION", raising=False)
        assert mgr.effective_mode == ThemeMode.DARK

        monkeypatch.setenv("GTK_THEME", "Adwaita-Dark")
        assert mgr.effective_mode == ThemeMode.DARK
        monkeypatch.setenv("GTK_THEME", "Adwaita")
        assert mgr.effective_mode == ThemeMode.LIGHT

    def test_detect_linux_gsettings_and_kde(self, tmp_path, monkeypatch) -> None:
        mgr = ThemeManager(tmp_path)
        fake_run = MagicMock(return_value=types.SimpleNamespace(stdout="'default'\n", returncode=0))
        monkeypatch.setattr(theme_mod.shutil, "which", lambda name: "/usr/bin/" + name)
        monkeypatch.setattr("subprocess.run", fake_run)
        monkeypatch.setenv("GTK_THEME", "")
        monkeypatch.delenv("KDE_SESSION_VERSION", raising=False)
        assert mgr._detect_linux() == ThemeMode.LIGHT

        fake_run.return_value = types.SimpleNamespace(stdout="'prefer-dark'\n", returncode=0)
        assert mgr._detect_linux() == ThemeMode.DARK

        # gsettings fails -> KDE branch
        def fail_gsettings(cmd, **kw):
            if "gsettings" in cmd[0]:
                raise OSError("no display")
            return types.SimpleNamespace(stdout="Breeze Dark\n", returncode=0)

        monkeypatch.setattr("subprocess.run", fail_gsettings)
        monkeypatch.setenv("KDE_SESSION_VERSION", "5")
        assert mgr._detect_linux() == ThemeMode.DARK

    def test_detect_windows_macos_and_fallback(self, tmp_path, monkeypatch) -> None:
        mgr = ThemeManager(tmp_path)
        fake_winreg = types.ModuleType("winreg")
        fake_winreg.HKEY_CURRENT_USER = 1
        fake_winreg.OpenKey = lambda *a: "key"
        fake_winreg.QueryValueEx = lambda k, n: (1, 0)
        fake_winreg.CloseKey = lambda k: None
        monkeypatch.setitem(sys.modules, "winreg", fake_winreg)
        assert mgr._detect_windows() == ThemeMode.LIGHT
        fake_winreg.QueryValueEx = lambda k, n: (0, 0)
        assert mgr._detect_windows() == ThemeMode.DARK

        monkeypatch.setattr(theme_mod.shutil, "which", lambda _: None)
        assert mgr._detect_macos() == ThemeMode.LIGHT
        monkeypatch.setattr(theme_mod.shutil, "which", lambda _: "/usr/bin/defaults")
        monkeypatch.setattr("subprocess.run",
                            lambda *a, **kw: types.SimpleNamespace(stdout="Dark\n", returncode=0))
        assert mgr._detect_macos() == ThemeMode.DARK

        monkeypatch.setattr(theme_mod.platform, "system", lambda: "Linux")
        monkeypatch.setattr(mgr, "_detect_linux", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
        assert mgr.effective_mode == ThemeMode.DARK

    def test_default_config_dir_platforms(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setattr(theme_mod.platform, "system", lambda: "Windows")
        monkeypatch.setenv("APPDATA", str(tmp_path))
        assert ThemeManager._default_config_dir() == tmp_path / "vaultkey"
        monkeypatch.setattr(theme_mod.platform, "system", lambda: "Darwin")
        assert ThemeManager._default_config_dir().parts[-2:] == ("Application Support", "vaultkey")
        monkeypatch.setattr(theme_mod.platform, "system", lambda: "Linux")
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        assert ThemeManager._default_config_dir() == tmp_path / "vaultkey"


class TestTrayManager:
    @pytest.fixture()
    def tray_unavailable(self, monkeypatch):
        import wallet.ui.tray as tray_mod
        monkeypatch.setattr(tray_mod, "_PYSTRAY_AVAILABLE", False)
        monkeypatch.setattr(tray_mod, "_PIL_AVAILABLE", False)
        return tray_mod

    def test_graceful_degradation(self, tray_unavailable) -> None:
        mgr = tray_unavailable.TrayManager()
        assert mgr.is_available is False
        assert mgr.start() is False
        mgr.stop()
        mgr.notify("t", "m")
        mgr.update_locked_state(True)

    @pytest.fixture()
    def tray_available(self, monkeypatch):
        """Reload wallet.ui.tray with fake pystray + PIL modules."""
        fake_menu = types.SimpleNamespace(SEPARATOR="---")
        fake_item = lambda label, action, *a, **kw: (label, action)
        fake_pystray = types.ModuleType("pystray")
        fake_pystray.Menu = lambda *items: list(items)
        fake_pystray.Menu.SEPARATOR = "---"
        fake_pystray.MenuItem = fake_item
        fake_pystray.Icon = MagicMock()

        fake_pil = types.ModuleType("PIL")
        fake_image = types.ModuleType("PIL.Image")
        fake_image.Image = MagicMock()
        fake_image.new = MagicMock()
        fake_draw = types.ModuleType("PIL.ImageDraw")
        fake_draw.ImageDraw = MagicMock()
        fake_pil.Image = MagicMock()
        fake_pil.Image.new = MagicMock()
        fake_pil.ImageDraw = MagicMock()

        monkeypatch.setitem(sys.modules, "pystray", fake_pystray)
        monkeypatch.setitem(sys.modules, "PIL", fake_pil)
        monkeypatch.setitem(sys.modules, "PIL.Image", fake_image)
        monkeypatch.setitem(sys.modules, "PIL.ImageDraw", fake_draw)
        import wallet.ui.tray as tray_mod
        importlib.reload(tray_mod)
        yield tray_mod
        importlib.reload(tray_mod)
        for name in ("pystray", "PIL", "PIL.Image", "PIL.ImageDraw"):
            sys.modules.pop(name, None)

    def test_start_stop_and_handlers(self, tray_available) -> None:
        calls = []
        mgr = tray_available.TrayManager(
            on_show=lambda: calls.append("show"),
            on_hide=lambda: calls.append("hide"),
            on_lock=lambda: calls.append("lock"),
            on_settings=lambda: calls.append("settings"),
            on_quit=lambda: calls.append("quit"),
        )
        assert mgr.is_available is True
        assert mgr.start() is True
        assert mgr._icon is not None
        mgr.notify("title", "message")
        mgr.update_locked_state(locked=False)
        mgr.update_locked_state(locked=True)

        mgr._handle_toggle_window(None, None)
        assert "hide" in calls
        assert mgr._window_visible is False
        mgr._handle_toggle_window(None, None)
        assert "show" in calls
        mgr._handle_show(None, None)
        mgr._handle_lock(None, None)
        assert "lock" in calls
        mgr._handle_settings(None, None)
        assert "settings" in calls
        mgr._handle_quit(None, None)
        assert "quit" in calls
        assert mgr._icon is None
        mgr.stop()

    def test_start_failure_and_run_error(self, tray_available, monkeypatch) -> None:
        mgr = tray_available.TrayManager()
        monkeypatch.setattr(mgr, "_create_icon_image", lambda: (_ for _ in ()).throw(OSError("boom")))
        assert mgr.start() is False
        assert mgr.is_available is False

        mgr2 = tray_available.TrayManager()
        mgr2._icon = MagicMock()
        mgr2._icon.run.side_effect = RuntimeError("thread error")
        mgr2._icon.notify.side_effect = RuntimeError("notify error")
        mgr2._icon.update_menu.side_effect = RuntimeError("menu error")
        mgr2._run_tray()
        mgr2.notify("t", "m")
        mgr2.update_locked_state(True)
        mgr2._icon.stop.side_effect = RuntimeError("stop error")
        mgr2.stop()

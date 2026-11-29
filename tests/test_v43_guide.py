"""The in-app Guide page must only describe commands and flags that really exist."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GUIDE = (ROOT / "ui" / "src" / "pages" / "GuidePage.jsx").read_text(encoding="utf-8")
LAUNCHER = (ROOT / "aegisscan.bat").read_text(encoding="utf-8")
TUNNEL = (ROOT / "deploy" / "tunnel" / "start-tunnel.ps1").read_text(encoding="utf-8")
MAIN = (ROOT / "main.py").read_text(encoding="utf-8")


def test_the_three_run_styles_are_the_launchers_modes_in_order():
    assert re.findall(r"command: 'aegisscan\.bat (\w+)'", GUIDE) == ["local", "any", "share"]
    for mode in ("local", "any", "share"):
        assert f'"%~1"=="{mode}"' in LAUNCHER
    menu = re.search(r"echo\s+1\s+(.*)\n.*echo\s+2\s+(.*)\n.*echo\s+3\s+(.*)", LAUNCHER)
    assert menu and "project" in menu.group(1).lower() and "any folder" in menu.group(2).lower() and "tunnel" in menu.group(3).lower()


def test_every_launcher_word_in_the_guide_is_a_real_mode():
    for word in set(re.findall(r"aegisscan\.bat (?:local|any|share|help)\b", GUIDE)):
        assert word.split()[1] in {"local", "any", "share", "help"}
    for flag in ("--allow", "--rebuild"):
        assert flag in LAUNCHER
    for flag in ("NewToken", "NoTunnel"):
        assert flag in TUNNEL


def test_every_command_line_flag_in_the_guide_exists():
    flags = set(re.findall(r"(?<![\w-])--[a-z][a-z-]+", GUIDE)) - {"--allow", "--rebuild"}
    assert flags >= {"--save-baseline", "--baseline", "--changed-since", "--fail-on", "--github-annotations", "--static-only"}
    for flag in flags:
        assert f'"{flag}"' in MAIN, f"{flag} is in the guide but not a command-line option"


def test_the_page_is_routed_and_in_the_menu():
    assert "path=\"/guide\"" in (ROOT / "ui" / "src" / "App.jsx").read_text(encoding="utf-8")
    assert "to: '/guide'" in (ROOT / "ui" / "src" / "components" / "shell" / "RailNav.jsx").read_text(encoding="utf-8")

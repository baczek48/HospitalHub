import json
import os
from pathlib import Path


def app_data_dir() -> Path:
    """Where the settings and crash.log live: %APPDATA%/HospitalHubV2, or
    the folder in HH_DATA_DIR — the portable HospitalHub Remote keeps them
    next to its exe (2026-10-28)."""
    portable = os.environ.get("HH_DATA_DIR")
    if portable:
        return Path(portable)
    app_data = os.environ.get("APPDATA") or Path.home()
    return Path(app_data) / "HospitalHubV2"


def _config_path() -> Path:
    config_dir = app_data_dir()
    config_dir.mkdir(parents=True, exist_ok=True)
    return config_dir / "config.json"


def _load_all() -> dict:
    # A damaged, unreadable or non-object config.json must not stop the login
    # dialog from opening (C4-07): it reads as "no settings".
    try:
        with open(_config_path(), "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):            # JSONDecodeError, UnicodeDecodeError
        return {}
    return data if isinstance(data, dict) else {}


def _save_all(data: dict) -> None:
    # Written to a temporary file and moved into place, so a crash mid-write
    # leaves the previous settings rather than half a file.
    try:
        path = _config_path()
        tmp = path.with_name(path.name + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink()
        except Exception:
            pass


# Settings of HospitalHub 1.x that 2.x understands the same way.
_V1_KEYS = ("last_vault", "vault_list", "active_vault_index", "column_widths",
            "sqldeveloper_path", "personal_vpn_vault", "vpn_provider_paths",
            "custom_vpn_providers", "vpn_autofill_enabled", "ssh_start_maximized",
            "hospital_sort_order", "theme")


def import_v1_settings_once() -> list:
    """Take over the settings of HospitalHub 1.x, once (2026-10-16).

    The installer replaces 1.x, but 1.x kept its settings in
    %APPDATA%/HospitalHub and 2.x in %APPDATA%/HospitalHubV2, so the
    registered vaults, the personal VPN vault and the VPN client paths were
    lost.  Only what 2.x has not set yet is taken; a vault 1.x knew is added
    to the list unless 2.x already has a vault of that type (one per type).
    The V1 file is only read.  Returns the keys taken.
    """
    data = _load_all()
    if data.get("v1_settings_imported"):
        return []
    app_data = os.environ.get("APPDATA") or Path.home()
    taken = []
    try:
        with open(Path(app_data) / "HospitalHub" / "config.json", "r",
                  encoding="utf-8") as f:
            old = json.load(f)
    except (OSError, ValueError):
        old = None
    if isinstance(old, dict):
        for key in _V1_KEYS:
            if key not in old:
                continue
            if key == "vault_list":
                mine = data.get("vault_list")
                mine = mine if isinstance(mine, list) else []
                theirs = old.get("vault_list")
                if not isinstance(theirs, list):
                    continue
                paths = {os.path.normcase(os.path.normpath(v.get("path") or ""))
                         for v in mine if isinstance(v, dict)}
                types = {v.get("type") for v in mine if isinstance(v, dict)}
                added = [v for v in theirs
                         if isinstance(v, dict) and v.get("path")
                         and v.get("type") not in types
                         and os.path.normcase(os.path.normpath(v["path"])) not in paths]
                if added:
                    data["vault_list"] = mine + added
                    taken.append(key)
            elif key == "active_vault_index":
                continue          # below: it points into 1.x's list
            elif key not in data:
                data[key] = old[key]
                taken.append(key)
        if ("active_vault_index" not in data
                and isinstance(old.get("active_vault_index"), int)
                and data.get("vault_list") == old.get("vault_list")):
            data["active_vault_index"] = old["active_vault_index"]
            taken.append("active_vault_index")
    data["v1_settings_imported"] = True
    _save_all(data)
    return taken


def load_last_vault() -> str | None:
    """Returns last used vault path, or None if not set / file missing."""
    data = _load_all()
    path = data.get("last_vault")
    if path and os.path.exists(path):
        return path
    return None


def save_last_vault(path: str) -> None:
    data = _load_all()
    data["last_vault"] = path
    _save_all(data)


def load_vault_list() -> list[dict]:
    """Returns list of registered vaults: [{"path": ..., "type": "global"|"private", "label": ...}, ...]"""
    data = _load_all()
    vaults = data.get("vault_list", [])
    if not isinstance(vaults, list):
        return []
    return [v for v in vaults
            if isinstance(v, dict) and os.path.exists(v.get("path", "") or "")]


def save_vault_list(vaults: list[dict]) -> None:
    data = _load_all()
    data["vault_list"] = vaults
    _save_all(data)


def register_vault(path: str, vault_type: str = "global", label: str = "") -> None:
    """Register vault, replacing any existing vault of the same type (max one per type)."""
    vaults = load_vault_list()
    normed = os.path.normpath(path)
    new_entry = {"path": normed, "type": vault_type, "label": label or os.path.basename(path)}
    # Remove existing vault of the same type (replace it)
    vaults = [v for v in vaults if v.get("type") != vault_type]
    # Also remove duplicate path if it existed under a different type
    vaults = [v for v in vaults if os.path.normpath(v["path"]) != normed]
    vaults.append(new_entry)
    save_vault_list(vaults)


def load_active_vault_index() -> int:
    """Returns index of active vault in vault_list."""
    index = _load_all().get("active_vault_index", 0)
    return index if isinstance(index, int) and index >= 0 else 0


def save_active_vault_index(index: int) -> None:
    data = _load_all()
    data["active_vault_index"] = index
    _save_all(data)


def load_column_widths(table_key: str) -> list | None:
    """Returns saved column widths list for given table, or None."""
    data = _load_all()
    return data.get("column_widths", {}).get(table_key)


def save_column_widths(table_key: str, widths: list) -> None:
    data = _load_all()
    if "column_widths" not in data:
        data["column_widths"] = {}
    data["column_widths"][table_key] = widths
    _save_all(data)


def load_sqldeveloper_path() -> str | None:
    return _load_all().get("sqldeveloper_path")


def save_sqldeveloper_path(path: str) -> None:
    data = _load_all()
    data["sqldeveloper_path"] = path
    _save_all(data)


def load_vpn_provider_paths() -> dict:
    """Returns dict: provider_name -> exe_path."""
    return _load_all().get("vpn_provider_paths", {})


def save_vpn_provider_paths(paths: dict) -> None:
    data = _load_all()
    data["vpn_provider_paths"] = paths
    _save_all(data)


def load_custom_vpn_providers() -> list:
    """Returns list of user-added VPN provider names."""
    return _load_all().get("custom_vpn_providers", [])


def save_custom_vpn_providers(providers: list) -> None:
    data = _load_all()
    data["custom_vpn_providers"] = providers
    _save_all(data)


def load_vpn_autofill_enabled() -> bool:
    """Returns whether automatic credential filling in VPN client windows is enabled."""
    return bool(_load_all().get("vpn_autofill_enabled", True))


def save_vpn_autofill_enabled(enabled: bool) -> None:
    data = _load_all()
    data["vpn_autofill_enabled"] = bool(enabled)
    _save_all(data)


def load_vpn_log_enabled() -> bool:
    """Whether VPN actions and errors are written to a readable log on this
    computer (diagnostics/actionlog.py).  Off unless switched on."""
    return bool(_load_all().get("vpn_log_enabled", False))


def save_vpn_log_enabled(enabled: bool) -> None:
    data = _load_all()
    data["vpn_log_enabled"] = bool(enabled)
    _save_all(data)


def load_ssh_start_maximized() -> bool:
    """Returns whether the SSH terminal window should open maximized."""
    data = _load_all()
    return bool(data.get("ssh_start_maximized", True))


def save_ssh_start_maximized(enabled: bool) -> None:
    data = _load_all()
    data["ssh_start_maximized"] = bool(enabled)
    _save_all(data)


def load_rdp_in_terminal() -> bool:
    """Where the RDP button opens a session (2026-11-13): True — as a tab of
    the terminal window (ui.rdp_embedded, "Wsparcie Claude" available),
    False — a separate mstsc window, as before.  The other one is always in
    the button's menu."""
    return bool(_load_all().get("rdp_in_terminal", False))


def save_rdp_in_terminal(enabled: bool) -> None:
    data = _load_all()
    data["rdp_in_terminal"] = bool(enabled)
    _save_all(data)


def load_claude_strip_screens() -> bool:
    """Saved "Wsparcie Claude" threads keep no screenshots (2026-11-13):
    sealing a record replaces its images with a line of text.  On by default."""
    return bool(_load_all().get("claude_strip_screens", True))


def save_claude_strip_screens(enabled: bool) -> None:
    data = _load_all()
    data["claude_strip_screens"] = bool(enabled)
    _save_all(data)


def load_claude_thread_days() -> int:
    """Saved threads not used for this many days are deleted; 0 — never."""
    try:
        return max(0, int(_load_all().get("claude_thread_days", 30)))
    except (TypeError, ValueError):
        return 30


def save_claude_thread_days(days: int) -> None:
    data = _load_all()
    data["claude_thread_days"] = max(0, int(days))
    _save_all(data)


_VPN_PANES = ("right", "left", "window")


def load_vpn_pane() -> str:
    """Where the VPN vault stands with the main one open (2026-10-26): a pane
    at the "right" or "left", or a "window" of its own."""
    v = _load_all().get("vpn_pane", "right")
    return v if v in _VPN_PANES else "right"


def save_vpn_pane(layout: str) -> None:
    if layout not in _VPN_PANES:
        return
    data = _load_all()
    data["vpn_pane"] = layout
    _save_all(data)


def load_hospital_sort_order() -> str:
    """Returns sort order for hospital list: 'none', 'asc' or 'desc'."""
    order = _load_all().get("hospital_sort_order", "none")
    if order not in ("none", "asc", "desc"):
        return "none"
    return order


def save_hospital_sort_order(order: str) -> None:
    if order not in ("none", "asc", "desc"):
        order = "none"
    data = _load_all()
    data["hospital_sort_order"] = order
    _save_all(data)


_THEMES = ("dark", "light", "navy", "mint")


#: Portable tabs that can be hidden (owner, 2026-12-08): key → shown by default.
REMOTE_TABS = {"upgrade": True, "si": True}


def load_remote_tabs() -> dict:
    """Which optional Portable tabs are shown: {"upgrade": bool, "si": bool}."""
    raw = _load_all().get("remote_tabs")
    raw = raw if isinstance(raw, dict) else {}
    return {k: bool(raw.get(k, v)) for k, v in REMOTE_TABS.items()}


def save_remote_tab(key: str, shown: bool) -> None:
    if key not in REMOTE_TABS:
        return
    data = _load_all()
    tabs = data.get("remote_tabs")
    tabs = dict(tabs) if isinstance(tabs, dict) else {}
    tabs[key] = bool(shown)
    data["remote_tabs"] = tabs
    _save_all(data)


def load_theme() -> str:
    """Returns the UI theme: 'dark' (default), 'light', 'navy' or 'mint'."""
    theme = _load_all().get("theme", "dark")
    return theme if theme in _THEMES else "dark"


def save_theme(theme: str) -> None:
    data = _load_all()
    data["theme"] = theme if theme in _THEMES else "dark"
    _save_all(data)


def load_personal_vpn_vault() -> str | None:
    """Returns path to user's personal VPN vault, or None if not set."""
    path = _load_all().get("personal_vpn_vault")
    if path and os.path.exists(path):
        return path
    return None


def save_personal_vpn_vault(path: str) -> None:
    data = _load_all()
    data["personal_vpn_vault"] = path
    _save_all(data)


def load_obs_panel() -> dict:
    """Panel AMMS, do którego przycisk „Stan bazy” w oknie SSH wysyła stan bazy
    (2026-12-10, obserwatorium.py): adres i klucz HospitalHub z ustawień panelu."""
    d = _load_all().get("obs_panel")
    d = d if isinstance(d, dict) else {}
    return {"url": str(d.get("url") or ""), "key": str(d.get("key") or "")}


def load_obs_dbs(machine: str) -> dict:
    """Bazy zaznaczone przy „Zbierz dane” na danej maszynie (login@adres): {"chosen": [...], "known": [...]}.
    Baza spoza "known" (nowa na maszynie) jest domyślnie zaznaczona."""
    d = (_load_all().get("obs_dbs") or {}).get(machine)
    d = d if isinstance(d, dict) else {}
    return {"chosen": [str(x) for x in d.get("chosen") or []], "known": [str(x) for x in d.get("known") or []]}


def save_obs_dbs(machine: str, chosen: list, known: list) -> None:
    data = _load_all()
    all_dbs = data.get("obs_dbs") if isinstance(data.get("obs_dbs"), dict) else {}
    all_dbs[machine] = {"chosen": list(chosen), "known": list(known)}
    data["obs_dbs"] = all_dbs
    _save_all(data)


def save_obs_panel(url: str, key: str) -> None:
    data = _load_all()
    data["obs_panel"] = {"url": url or "", "key": key or ""}
    _save_all(data)



def _vault_key(vault_path: str) -> str:
    return os.path.normcase(os.path.abspath(vault_path)) if vault_path else ""


def load_export_choice(vault_path: str) -> dict:
    """Co przy „Eksportuj vault…” zostało ostatnio odznaczone (2026-12-17), dla tego pliku
    vaulta: {"skip": [id…], "no_password": [id…]} — same identyfikatory, bez nazw i haseł."""
    d = (_load_all().get("export_choice") or {}).get(_vault_key(vault_path))
    d = d if isinstance(d, dict) else {}
    return {"skip": [str(x) for x in d.get("skip") or []],
            "no_password": [str(x) for x in d.get("no_password") or []]}


def save_export_choice(vault_path: str, skip, no_password) -> None:
    data = _load_all()
    all_choices = data.get("export_choice") if isinstance(data.get("export_choice"), dict) else {}
    key = _vault_key(vault_path)
    if skip or no_password:
        all_choices[key] = {"skip": sorted(skip), "no_password": sorted(no_password)}
    else:
        all_choices.pop(key, None)
    data["export_choice"] = all_choices
    _save_all(data)


def load_notes_view() -> dict:
    """The hospital notes window (2026-12-17): wrapping, line numbers,
    monospace, sections, zoom and its size — one for every hospital."""
    value = _load_all().get("notes_view")
    return value if isinstance(value, dict) else {}


def save_notes_view(state: dict) -> None:
    data = _load_all()
    data["notes_view"] = {k: state[k] for k in ("wrap", "numbers", "mono", "outline",
                                                  "zoom", "geometry") if k in state}
    _save_all(data)



def load_db_state_unlock() -> str:
    """"Stan bazy" unlocked on this computer (2026-12-17): the stored mark, or ""."""
    value = _load_all().get("db_state_unlock")
    return value if isinstance(value, str) else ""


def save_db_state_unlock(mark: str) -> None:
    data = _load_all()
    if mark:
        data["db_state_unlock"] = mark
    else:
        data.pop("db_state_unlock", None)
    _save_all(data)

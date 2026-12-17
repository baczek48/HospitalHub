"""One hospital out to its own vault file (2026-10-26, owner).

For a remote machine at a client: the file holds that one hospital only and
opens under a password of its own, never the master one.  Pure functions, no
Qt — the window code asks for the passwords and writes the file.

Items marked ``admin_only`` (machines, databases, logins) stay out unless the
export says to take them; then the file gets an admin password of its own too,
so the admin items are not visible there without it.
"""

from __future__ import annotations

import copy

import models

__all__ = ["admin_item_count", "export_hospital_data", "export_file_name",
           "export_vault_data", "vault_known_ids", "vault_selection_summary",
           "amms_id", "notes_id"]


def admin_item_count(hospital: models.Hospital) -> int:
    """How many admin-only machines, databases and logins the hospital has
    (logins inside an admin-only machine or database are not counted again)."""
    n = 0
    for item in list(hospital.machines) + list(hospital.databases):
        if item.admin_only:
            n += 1
        else:
            n += sum(1 for c in item.credentials if c.admin_only)
    return n


def _without_admin(hospital: models.Hospital) -> models.Hospital:
    h = copy.deepcopy(hospital)
    h.machines = [m for m in h.machines if not m.admin_only]
    h.databases = [d for d in h.databases if not d.admin_only]
    for item in h.machines + h.databases:
        item.credentials = [c for c in item.credentials if not c.admin_only]
    return h


def export_hospital_data(hospital: models.Hospital, *, include_admin: bool = False,
                         admin_hash: str = "", admin_salt: str = "") -> dict:
    """The vault content (before encryption) holding only `hospital`.

    With `include_admin` every item is kept and the admin hash/salt — of the
    export's own admin password — are required.
    """
    if include_admin:
        if not (admin_hash and admin_salt):
            raise ValueError("include_admin needs the export's admin password")
        data = models.to_dict([copy.deepcopy(hospital)])
        data["admin_hash"] = admin_hash
        data["admin_salt"] = admin_salt
        return data
    return models.to_dict([_without_admin(hospital)])


_BAD_CHARS = '<>:"/\\|?*'


def export_file_name(hospital_name: str) -> str:
    """A file name for the export: the hospital's name without the characters
    Windows does not allow, ``.vault`` at the end."""
    name = "".join("_" if ch in _BAD_CHARS or ord(ch) < 32 else ch
                   for ch in hospital_name).strip().rstrip(".")
    return (name or "szpital") + ".vault"


# ══════════════════════════════════════════════════════════════════════════
# The whole vault with a choice (2026-12-17, owner)
# ══════════════════════════════════════════════════════════════════════════
#
# "Plik → Eksportuj vault…": a copy of the main vault to another file, with
# what the owner ticked off left out — hospitals, machines, databases,
# logins, a hospital's AMMS account or notes — and logins that go without
# their password.  The open vault and its file are not touched; the export
# keeps the vault's admin password (admin items stay admin items), and no
# merge history ("sync": hashes of earlier values) goes along.

def amms_id(h: models.Hospital) -> str:
    return f"{h.id}@amms"


def notes_id(h: models.Hospital) -> str:
    return f"{h.id}@notes"


def vault_known_ids(hospitals) -> set:
    """Every id a choice can name (to forget the stale ones)."""
    ids = set()
    for h in hospitals:
        ids.update({h.id, amms_id(h), notes_id(h)})
        for item in list(h.machines) + list(h.databases):
            ids.add(item.id)
            ids.update(c.id for c in item.credentials)
    return ids


def _prune_references(h: models.Hospital) -> None:
    """The upgrade plan and the SI tab point only at what the file holds."""
    machines = {m.id for m in h.machines}
    databases = {d.id for d in h.databases}
    if isinstance(h.upgrade, dict) and h.upgrade:
        if isinstance(h.upgrade.get("order"), list):
            h.upgrade["order"] = [x for x in h.upgrade["order"] if x in machines]
        for g in h.upgrade.get("groups", []) or []:
            if isinstance(g, dict) and isinstance(g.get("machines"), list):
                g["machines"] = [x for x in g["machines"] if x in machines]
    if isinstance(h.si, dict) and h.si:
        if h.si.get("machine") and h.si["machine"] not in machines:
            h.si.pop("machine")
        if h.si.get("hl7_db") and h.si["hl7_db"] not in databases:
            h.si.pop("hl7_db")


def _chosen(hospitals, skip, no_password) -> list:
    out = []
    for hospital in hospitals:
        if hospital.id in skip:
            continue
        h = copy.deepcopy(hospital)
        h.machines = [m for m in h.machines if m.id not in skip]
        h.databases = [d for d in h.databases if d.id not in skip]
        for item in h.machines + h.databases:
            item.credentials = [c for c in item.credentials if c.id not in skip]
            for c in item.credentials:
                if c.id in no_password:
                    c.password = ""
        if amms_id(h) in skip:
            h.amms_url = h.amms_login = h.amms_password = ""
        elif amms_id(h) in no_password:
            h.amms_password = ""
        if notes_id(h) in skip:
            h.notes = ""
        _prune_references(h)
        out.append(h)
    return out


def export_vault_data(hospitals, *, skip=(), no_password=(), admin_hash: str = "",
                      admin_salt: str = "") -> dict:
    """The content (before encryption) of the exported copy of the vault."""
    data = models.to_dict(_chosen(hospitals, set(skip or ()), set(no_password or ())))
    if admin_hash and admin_salt:
        data["admin_hash"] = admin_hash
        data["admin_salt"] = admin_salt
    return data


def vault_selection_summary(hospitals, skip=(), no_password=()) -> list[str]:
    """What the choice leaves out, in words."""
    skip, no_password = set(skip or ()), set(no_password or ())
    n = {"h": 0, "m": 0, "d": 0, "l": 0, "p": 0, "a": 0, "n": 0}
    for h in hospitals:
        if h.id in skip:
            n["h"] += 1
            continue
        for key, items in (("m", h.machines), ("d", h.databases)):
            for item in items:
                if item.id in skip:
                    n[key] += 1
                    continue
                for c in item.credentials:
                    if c.id in skip:
                        n["l"] += 1
                    elif c.id in no_password and c.password:
                        n["p"] += 1
        if amms_id(h) in skip and (h.amms_url or h.amms_login or h.amms_password):
            n["a"] += 1
        elif amms_id(h) in no_password and h.amms_password:
            n["p"] += 1
        if notes_id(h) in skip and h.notes:
            n["n"] += 1
    words = [("h", "pominięte szpitale"), ("m", "pominięte maszyny"),
             ("d", "pominięte bazy"), ("l", "pominięte loginy"),
             ("p", "loginy bez hasła"), ("a", "bez konta AMMS"),
             ("n", "bez notatek")]
    return [f"{label}: {n[k]}" for k, label in words if n[k]]

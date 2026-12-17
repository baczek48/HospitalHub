"""2026-12-17 (owner): "Eksportuj vault (wybrane elementy)…" — a copy of the
main vault without the machines, logins and passwords ticked off.  The
one-hospital export stays as it was."""

import os
import sys

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))
_PARENT = os.path.dirname(_HERE)
if _PARENT not in sys.path:
    sys.path.insert(0, _PARENT)

import models  # noqa: E402
import vault_export  # noqa: E402
from crypto import decrypt, encrypt  # noqa: E402


def _vault():
    user = models.Credential(login="user", password="u")
    root = models.Credential(login="root", password="r", admin_only=True)
    app = models.Machine(ip="192.0.2.1", name="app", credentials=[user, root])
    db_srv = models.Machine(ip="192.0.2.2", name="db")
    amms = models.Database(host="192.0.2.2", name="AMMS",
                           credentials=[models.Credential(login="sa", password="s")])
    h1 = models.Hospital(name="Szpital A", machines=[app, db_srv], databases=[amms],
                         notes="notatka", amms_url="https://amms.example",
                         amms_login="a", amms_password="b")
    h1.upgrade = {"order": [app.id, db_srv.id],
                  "groups": [{"id": "g", "machines": [app.id, db_srv.id]}]}
    h1.si = {"machine": db_srv.id, "hl7_db": amms.id, "root": "/opt/si"}
    h2 = models.Hospital(name="Szpital B", machines=[models.Machine(ip="192.0.2.9", name="x")])
    return [h1, h2]


def test_everything_goes_without_a_choice_and_the_admin_password_too():
    hs = _vault()
    data = vault_export.export_vault_data(hs, admin_hash="H", admin_salt="S")
    assert models.to_dict(models.from_dict(data)) == models.to_dict(hs)
    assert (data["admin_hash"], data["admin_salt"]) == ("H", "S")
    assert "sync" not in data, "bez historii scalania"


def test_skipped_hospitals_machines_databases_logins_stay_out():
    hs = _vault()
    h1, h2 = hs
    app, db_srv = h1.machines
    skip = {h2.id, db_srv.id, app.credentials[1].id, h1.databases[0].id}
    (out,) = models.from_dict(vault_export.export_vault_data(hs, skip=skip))
    assert [m.name for m in out.machines] == ["app"]
    assert [c.login for c in out.machines[0].credentials] == ["user"]
    assert out.databases == []
    assert out.upgrade["order"] == [app.id] and out.upgrade["groups"][0]["machines"] == [app.id]
    assert out.si == {"root": "/opt/si"}
    # The open vault is not touched.
    assert len(h1.machines) == 2 and h1.si["machine"] == db_srv.id


def test_logins_and_the_amms_account_without_password_notes_out():
    hs = _vault()
    h1 = hs[0]
    user = h1.machines[0].credentials[0]
    (out, _b) = models.from_dict(vault_export.export_vault_data(
        hs, skip={vault_export.notes_id(h1)},
        no_password={user.id, vault_export.amms_id(h1)}))
    assert (out.machines[0].credentials[0].login, out.machines[0].credentials[0].password) \
        == ("user", "")
    assert (out.amms_login, out.amms_password, out.notes) == ("a", "", "")
    assert user.password == "u" and h1.amms_password == "b"


def test_summary_and_known_ids():
    hs = _vault()
    h1, h2 = hs
    skip = {h2.id, h1.machines[1].id, vault_export.notes_id(h1)}
    nopass = {h1.machines[0].credentials[0].id}
    assert vault_export.vault_selection_summary(hs, skip, nopass) == [
        "pominięte szpitale: 1", "pominięte maszyny: 1", "loginy bez hasła: 1",
        "bez notatek: 1"]
    assert vault_export.vault_selection_summary(hs) == []
    ids = vault_export.vault_known_ids(hs)
    assert h2.id in ids and vault_export.amms_id(h1) in ids


def test_the_file_opens_with_its_password():
    data = vault_export.export_vault_data(_vault())
    assert [h.name for h in models.from_dict(decrypt(encrypt(data, "haslo-123"),
                                                     "haslo-123"))] == ["Szpital A", "Szpital B"]


def test_the_choice_is_remembered_per_vault_file(tmp_path, monkeypatch):
    monkeypatch.setenv("HH_DATA_DIR", str(tmp_path))
    import config
    v = str(tmp_path / "glowny.vault")
    assert config.load_export_choice(v) == {"skip": [], "no_password": []}
    config.save_export_choice(v, {"b", "a"}, {"c"})
    assert config.load_export_choice(v) == {"skip": ["a", "b"], "no_password": ["c"]}
    assert config.load_export_choice(str(tmp_path / "inny.vault"))["skip"] == []
    config.save_export_choice(v, set(), set())
    assert config.load_export_choice(v)["skip"] == []


@pytest.fixture(scope="module")
def qapp():
    from PyQt6.QtWidgets import QApplication
    return QApplication.instance() or QApplication([])


def _rows(dlg):
    from ui.vault_export_dialog import _ID
    return {i.data(0, _ID): i for i in dlg._items()}


def test_the_dialog_tree(qapp):
    from PyQt6.QtCore import Qt
    from ui.vault_export_dialog import ExportVaultDialog
    hs = _vault()
    h1, h2 = hs
    app = h1.machines[0]
    user, root = app.credentials
    dlg = ExportVaultDialog(None, hs, False, {"skip": [h2.id], "no_password": [user.id]},
                            admin_items=1)
    rows = _rows(dlg)
    assert root.id not in rows, "admin zablokowany: pozycji admina nie ma na liście"
    assert dlg.choice() == ({h2.id}, {user.id})
    assert rows[h2.machines[0].id].isDisabled(), "pod odznaczonym szpitalem wyszarzone"
    rows[app.id].setCheckState(0, Qt.CheckState.Unchecked)
    assert rows[user.id].isDisabled()
    rows[vault_export.amms_id(h1)].setCheckState(1, Qt.CheckState.Unchecked)
    skip, nopass = dlg.choice()
    assert skip == {h2.id, app.id} and nopass == {user.id, vault_export.amms_id(h1)}
    assert "pominięte szpitale: 1" in dlg._counts.text()
    dlg._tick_all(True)
    assert dlg.choice()[0] == {app.id}
    dlg._filter.setText("192.0.2.9")
    assert rows[h1.id].isHidden() and not rows[h2.id].isHidden()
    dlg.deleteLater()


def test_admin_items_listed_with_the_admin_unlocked_and_remembered_when_hidden(qapp):
    from ui.vault_export_dialog import ExportVaultDialog
    hs = _vault()
    root = hs[0].machines[0].credentials[1]
    dlg = ExportVaultDialog(None, hs, True, {"skip": [], "no_password": []})
    assert root.id in _rows(dlg)
    dlg.deleteLater()
    dlg = ExportVaultDialog(None, hs, False, {"skip": [root.id], "no_password": []})
    assert dlg.choice()[0] == {root.id}
    dlg.deleteLater()


def test_the_menu_offers_the_vault_export_and_the_hospital_export_is_unchanged():
    with open(os.path.join(_PARENT, "ui", "main_window.py"), encoding="utf-8") as f:
        src = f.read()
    assert "Eksportuj vault (wybrane elementy)…" in src
    assert "ExportHospitalDialog(self, hospital.name," in src


def test_the_panel_address_and_key_have_one_place_in_settings():
    """2026-12-17: Ustawienia → Panel serwisowy AMMS… in HH and Portable."""
    for name in ("main_window.py", "remote_window.py"):
        with open(os.path.join(_PARENT, "ui", name), encoding="utf-8") as f:
            src = f.read()
        assert "Panel serwisowy AMMS…" in src and "PanelSettingsDialog(self).exec()" in src

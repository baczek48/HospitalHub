"""2026-12-17 (owner): collecting the database state unlocked once, with the
admin password — "nie chcę, żeby wszyscy mieli do tego dostęp"."""

import os
import sys

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))
_PARENT = os.path.dirname(_HERE)
if _PARENT not in sys.path:
    sys.path.insert(0, _PARENT)


@pytest.fixture(scope="module")
def app():
    from PyQt6.QtWidgets import QApplication
    return QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def _private(tmp_path, monkeypatch):
    monkeypatch.setenv("HH_DATA_DIR", str(tmp_path / "hh_data"))
    monkeypatch.setenv("COMPUTERNAME", "PC-TEST")
    monkeypatch.setenv("USERNAME", "serwis")
    from PyQt6.QtWidgets import QMessageBox
    monkeypatch.setattr(QMessageBox, "information", staticmethod(lambda *a, **k: None))


@pytest.fixture
def lock():
    from ui import db_state_lock
    return db_state_lock


def test_locked_by_default_and_the_mark_is_this_computers(app, lock, monkeypatch):
    assert not lock.unlocked()
    lock.set_unlocked(True)
    assert lock.unlocked()
    monkeypatch.setenv("USERNAME", "ktos-inny")           # another Windows account
    assert not lock.unlocked()
    monkeypatch.setenv("USERNAME", "serwis")
    monkeypatch.setenv("COMPUTERNAME", "INNY-PC")         # config copied elsewhere
    assert not lock.unlocked()
    monkeypatch.setenv("COMPUTERNAME", "PC-TEST")
    lock.set_unlocked(False)
    assert not lock.unlocked()
    import config
    assert "db_state_unlock" not in config._load_all()


def _fake_dialog(monkeypatch, password, accepted=True):
    from ui import dialogs

    class D:
        def __init__(self, parent, verify=None):
            self.verify = verify

        def setWindowTitle(self, _t):
            pass

        def exec(self):
            return accepted

        def get_password(self):
            return password
    monkeypatch.setattr(dialogs, "AdminUnlockDialog", D)


def test_the_admin_password_unlocks_a_wrong_one_does_not(app, lock, monkeypatch):
    from crypto import hash_admin_password
    h, s = hash_admin_password("admin-pass")
    _fake_dialog(monkeypatch, "zle")
    assert not lock.ask_unlock(None, h, s) and not lock.unlocked()
    _fake_dialog(monkeypatch, "admin-pass", accepted=False)
    assert not lock.ask_unlock(None, h, s) and not lock.unlocked()
    _fake_dialog(monkeypatch, "admin-pass")
    seen = []
    lock.notifier().changed.connect(seen.append)
    assert lock.ask_unlock(None, h, s) and lock.unlocked()
    assert seen == [True]


def test_without_an_admin_password_nothing_unlocks(app, lock, monkeypatch):
    _fake_dialog(monkeypatch, "cokolwiek")
    assert not lock.ask_unlock(None, "", "") and not lock.unlocked()


@pytest.fixture
def win(app, tmp_path):
    import models
    from crypto import hash_admin_password
    from ui import main_window as mw
    h, s = hash_admin_password("admin-pass")
    m = models.Machine(ip="192.0.2.15", name="srem-db", connection_type="SSH")
    m.db_state = True
    hosp = models.Hospital(name="Szpital A", machines=[m])
    w = mw.MainWindow(str(tmp_path / "never.vault"), "pw", [hosp], admin_hash=h, admin_salt=s)
    w._hospital_list.setCurrentRow(0)
    yield w
    w._unsaved = False


def _db_buttons(w):
    from PyQt6.QtCore import QCoreApplication, QEvent
    from PyQt6.QtWidgets import QPushButton
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete.value)
    return w._detail_panel.findChildren(QPushButton, "dbStateButton")


def _settings_action(w):
    for menu_act in w.menuBar().actions():
        if menu_act.text() == "Ustawienia":
            menu = menu_act.menu()
            menu.aboutToShow.emit()
            return [a for a in menu.actions() if "stanu baz" in a.text()][0]
    raise AssertionError("brak menu Ustawienia")


def test_the_hospital_view_hides_everything_until_unlocked(win, lock, monkeypatch):
    assert not [b for b in _db_buttons(win) if not b.isHidden()]
    assert not win._act_obs_file.isVisible()
    act = _settings_action(win)
    assert act.text() == "Odblokuj zbieranie stanu baz…"
    _fake_dialog(monkeypatch, "admin-pass")
    act.trigger()
    assert lock.unlocked()
    assert [b for b in _db_buttons(win) if not b.isHidden()]          # at once, no restart
    assert win._act_obs_file.isVisible()
    act = _settings_action(win)
    assert act.text() == "Zablokuj zbieranie stanu baz"
    act.trigger()                                                    # no password to lock
    assert not lock.unlocked()
    assert not [b for b in _db_buttons(win) if not b.isHidden()]


def test_the_machine_option_is_kept_but_greyed_while_locked(app, lock):
    import models
    from ui.dialogs import MachineDialog
    m = models.Machine(ip="192.0.2.15", name="srem-db", connection_type="SSH")
    m.db_state = True
    d = MachineDialog(None, m)
    assert not d._db_state_cb.isEnabled() and d._db_state_cb.isChecked()
    lock.set_unlocked(True)
    d = MachineDialog(None, m)
    assert d._db_state_cb.isEnabled()


def test_the_terminal_refuses_while_locked(app, lock, monkeypatch):
    from ui.ssh_panel import SshDialog
    told = []
    from PyQt6.QtWidgets import QMessageBox
    monkeypatch.setattr(QMessageBox, "information", staticmethod(lambda *a, **k: told.append(a[2])))
    fake = type("F", (), {"_current_session": lambda self: None})()
    SshDialog._collect_db_state(fake)
    assert told and "zablokowane" in told[0]

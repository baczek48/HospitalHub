"""2026-11-15 (owner): the "Aktualizacja" tab of HospitalHub Portable —
an editable upgrade plan, typed into the terminals of a group's machines at
once, with the exit code read back per machine."""

import os
import sys
import time

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))
_PARENT = os.path.dirname(_HERE)
for _p in (_PARENT, _HERE):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import models  # noqa: E402
import upgrade_plan as up  # noqa: E402


# ── The plan ─────────────────────────────────────────────────────────────

def test_the_default_plan_is_the_owners_notes():
    plan = up.default_plan()
    names = [g["name"] for g in plan["groups"]]
    assert names[0].startswith("AMMS") and "Balancer" in names
    amms = plan["groups"][0]
    install = next(c for c in amms["commands"] if c["label"] == "Instaluj")
    assert "AMMS_{WERSJA}-standard.jar /u01/upgrade.xml" in install["text"]
    assert install["requires_stopped"] and install["confirm"]
    # Its own service, not "any java": WildFly and Tomcat share machines.
    assert amms["process"] == "java.*WildflyAMMS"
    assert plan["groups"][1]["process"] == "java.*integrationPlatform"


def test_normalize_keeps_a_saved_plan_and_fills_an_empty_one():
    assert up.normalize_plan({})["groups"]
    assert up.normalize_plan(None)["groups"]
    saved = {"version": "6.10", "order": ["a"], "groups": [
        {"id": "g", "name": "X", "machines": ["a"],
         "commands": [{"id": "c", "label": "L", "text": "ls"}]}]}
    plan = up.normalize_plan(saved)
    assert plan["version"] == "6.10" and plan["order"] == ["a"]
    assert plan["groups"][0]["commands"][0] == {
        "id": "c", "label": "L", "text": "ls", "confirm": False,
        "requires_stopped": False}
    assert plan["groups"][0]["process"] == ""


def test_the_plan_is_saved_with_the_hospital():
    h = models.Hospital(name="S")
    assert "upgrade" not in models.to_dict([h])["hospitals"][0]
    h.upgrade = {"version": "1", "order": [], "groups": []}
    back = models.from_dict(models.to_dict([h]))[0]
    assert back.upgrade == h.upgrade
    assert models.from_dict({"hospitals": [{"name": "old"}]})[0].upgrade == {}


def test_variables_are_filled_in():
    assert up.expand("a_{WERSJA}_{DATA}", " 6.10.01.83 ", "20261115") == \
        "a_6.10.01.83_20261115"


def test_the_marker_is_not_found_in_the_echoed_command():
    cmd = {"text": "echo hi"}
    line = up.build_line(cmd, {}, "", "tok123")
    assert not up.marker_re("tok123").search(line)
    assert up.marker_re("tok123").search("\x1b[90m[HH tok123] kod 0\x1b[0m")
    assert up.strip_ansi("\x1b[1;31mX\x1b[0m") == "X"


def test_comments_and_empty_lines_are_left_out():
    line = up.build_line({"text": "# stop\n\nsystemctl stop amms\n"}, {}, "", "t")
    assert line.startswith("systemctl stop amms; __hh=$?")


# ── The panel and the window ─────────────────────────────────────────────

@pytest.fixture(scope="module")
def app():
    pytest.importorskip("PyQt6")
    from PyQt6.QtWidgets import QApplication
    return QApplication.instance() or QApplication([])


def pump(ms):
    from PyQt6.QtCore import QEvent
    from PyQt6.QtWidgets import QApplication
    end = time.monotonic() + ms / 1000
    while time.monotonic() < end:
        QApplication.processEvents()
        QApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete.value)
        time.sleep(0.005)


def _hospital():
    c = models.Credential(login="root", password="pw")
    ms = [models.Machine(ip=f"10.0.0.{n}", name=nm, credentials=[c])
          for n, nm in ((45, "srvJBoss1"), (46, "srvJBoss2"), (50, "pi1"))]
    ms.append(models.Machine(ip="10.0.0.53", name="win",
                             connection_type="RDP"))
    return models.Hospital(name="Szpital", machines=ms)


def test_the_panel_lists_ssh_machines_in_the_plan_order(app):
    from ui.upgrade_panel import UpgradePanel
    h = _hospital()
    a, b, c = h.machines[:3]
    h.upgrade = up.default_plan()
    h.upgrade["order"] = [c.id, a.id]
    h.upgrade["groups"][0]["machines"] = [a.id, b.id]
    p = UpgradePanel(h)
    saves = []
    p.data_changed.connect(lambda: saves.append(1))
    assert [m.ip for m in p._order_machines()] == ["10.0.0.50", "10.0.0.45"]
    # A group's machines follow the list order; those not in it come last.
    assert [m.ip for m in p.machines_of(h.upgrade["groups"][0])] == \
        ["10.0.0.45", "10.0.0.46"]
    p._list.setCurrentRow(1)
    p._move_selected(-1)
    pump(50)
    assert h.upgrade["order"] == [a.id, c.id] and saves
    assert p._list.currentRow() == 0
    opened = []
    p.open_requested.connect(opened.append)
    p._order_machines() and p.open_requested.emit(p._order_machines())
    assert [m.ip for m in opened[0]] == ["10.0.0.45", "10.0.0.50"]


class _FakeWorker:
    def __init__(self):
        self.sent = []
        self._channel = object()

    def send(self, data):
        self.sent.append(data)


@pytest.fixture
def window(app, tmp_path):
    from crypto import encrypt
    from ui.remote_window import RemoteWindow
    h = _hospital()
    h.upgrade = up.default_plan()
    a, b, c = h.machines[:3]
    h.upgrade["order"] = [a.id, b.id, c.id]
    h.upgrade["groups"][0]["machines"] = [a.id, b.id]
    path = tmp_path / "s.vault"
    path.write_bytes(encrypt(models.to_dict([h]), "p"))
    w = RemoteWindow(str(path), "p", models.from_dict(models.to_dict([h])))
    yield w
    w._sessions.clear()
    w.close_without_asking()
    pump(50)


def _fake_session(window, machine):
    class S:
        is_rdp = False
        reconnecting = False
    s = S()
    s.machine, s.worker = machine, _FakeWorker()
    window._sessions.append(s)
    return s


def test_the_upgrade_tab_sits_next_to_the_machines(window):
    tabs = window._left_tabs
    assert [tabs.tabText(i) for i in range(tabs.count())] ==         ["Maszyny", "Pliki", "Aktualizacja AMMS", "SI"]


def test_a_command_goes_to_every_machine_of_the_group(window, monkeypatch):
    from PyQt6.QtWidgets import QMessageBox
    h = window._hospital
    a, b = h.machines[:2]
    sa, sb = _fake_session(window, a), _fake_session(window, b)
    panel = window._upgrade_panel
    group = panel.plan["groups"][0]
    stop = next(c for c in group["commands"] if c["label"] == "Procesy java")
    window._run_upgrade_command(group, stop, panel.machines_of(group))
    for s in (sa, sb):
        assert len(s.worker.sent) == 1
        assert s.worker.sent[0].decode().startswith("pgrep -af java")
        assert s.worker.sent[0].endswith(b"\r")
    assert panel._status[(group["id"], a.id)][0] == "run"

    token = window._upgrade_wait[id(sa)]["re"].pattern.split(" ")[1].rstrip("\\]")
    window._upgrade_output(sa, "[HH " + token[:4])
    window._upgrade_output(sa, token[4:] + "]\x1b[0m kod 0\r\n")
    assert panel._status[(group["id"], a.id)][0] == "ok"
    tok_b = window._upgrade_wait[id(sb)]["re"].pattern.split(" ")[1].rstrip("\\]")
    window._upgrade_output(sb, f"\x1b[90m[HH {tok_b}] kod 3\x1b[0m")
    assert panel._status[(group["id"], b.id)] [0] == "fail"
    assert not window._upgrade_wait


def test_a_missing_version_or_tab_is_reported(window, monkeypatch):
    from PyQt6.QtWidgets import QMessageBox
    warned = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: warned.append(a))
    monkeypatch.setattr(QMessageBox, "information", lambda *a, **k: warned.append(a))
    panel = window._upgrade_panel
    group = panel.plan["groups"][0]
    install = next(c for c in group["commands"] if c["label"] == "Instaluj")
    window._run_upgrade_command(group, install, panel.machines_of(group))
    assert "wersję" in warned[-1][2]
    other = next(c for c in group["commands"] if c["label"] == "Procesy java")
    window._run_upgrade_command(group, other, panel.machines_of(group))
    assert "Otwórz karty po kolei" in warned[-1][2]


def test_a_confirmed_command_asks_and_ctrl_c_ends_a_wait(window, monkeypatch):
    from PyQt6.QtWidgets import QMessageBox
    asked = []

    def fake_exec(box):
        asked.append(box.text())
        return 0
    monkeypatch.setattr(QMessageBox, "exec", fake_exec)
    h = window._hospital
    sa = _fake_session(window, h.machines[0])
    panel = window._upgrade_panel
    panel._version.setText("6.10.01.83")
    group = panel.plan["groups"][0]
    install = next(c for c in group["commands"] if c["label"] == "Instaluj")
    window._run_upgrade_command(group, install, panel.machines_of(group))
    assert asked and "AMMS_6.10.01.83-standard.jar" in asked[0]
    assert "10.0.0.46" in asked[0] and "POMINIĘTE" in asked[0]
    assert not sa.worker.sent                      # "Anuluj" by default

    start = next(c for c in group["commands"] if c["label"] == "Start + log")
    window._run_upgrade_command(group, start, panel.machines_of(group)[:1])
    assert b"tail -f" in sa.worker.sent[-1]
    sent_ctrl = []
    monkeypatch.setattr(window, "_send_one", lambda s, d, c: sent_ctrl.append(d))
    window._interrupt_upgrade(group, panel.machines_of(group))
    assert sent_ctrl == [b"\x03"]
    assert panel._status[(group["id"], h.machines[0].id)][0] == "stop"


# ── 2026-11-26 (owner): "Aktualizacja AMMS" + the hospital's upgrade notes ──

def test_the_notes_are_kept_in_the_plan():
    assert up.default_plan()["notes"] == ""
    saved = up.default_plan()
    saved["notes"] = "AMMS\nsystemctl stop amms\n"
    assert up.normalize_plan(saved)["notes"] == saved["notes"]
    # A plan without groups (all deleted) still keeps its notes.
    assert up.normalize_plan({"notes": "x", "groups": []})["notes"] == "x"
    assert up.normalize_plan({"groups": saved["groups"]})["notes"] == ""


def test_a_notes_file_is_read_in_utf8_or_the_windows_code_page(tmp_path):
    from ui.upgrade_panel import read_text_file
    (tmp_path / "u8.txt").write_bytes("zażółć\r\nlinia".encode("utf-8-sig"))
    (tmp_path / "cp.txt").write_bytes("zażółć\r\nlinia".encode("cp1250"))
    assert read_text_file(str(tmp_path / "u8.txt")) == "zażółć\nlinia"
    assert read_text_file(str(tmp_path / "cp.txt")) == "zażółć\nlinia"


def test_the_panel_shows_and_saves_the_notes(app):
    from PyQt6.QtWidgets import QTextEdit
    import ui.upgrade_panel as panel
    h = _hospital()
    p = panel.UpgradePanel(h)
    saves = []
    p.data_changed.connect(lambda: saves.append(1))
    p._edit_notes()
    dlg = p._notes_dlg
    # Not modal (owner): the main window stays usable while it is open.
    assert dlg is not None and dlg.isVisible() and not dlg.isModal()
    dlg.text.setPlainText("aktualizacja z 192.0.2.53")
    assert dlg.dirty()
    dlg.save_btn.click()
    pump(50)
    assert h.upgrade["notes"] == "aktualizacja z 192.0.2.53\n" and saves
    assert not dlg.dirty() and dlg.isVisible()      # saved, still open
    views = [w for w in p._scroll.widget().findChildren(QTextEdit)
             if w.isReadOnly()]
    assert views and "192.0.2.53" in views[0].toPlainText()
    back = models.from_dict(models.to_dict([h]))[0]
    assert back.upgrade["notes"] == h.upgrade["notes"]
    # A second click brings the same window back, not a new one.
    p._edit_notes()
    assert p._notes_dlg is dlg
    # Pinned = above every window, so a click on the main one never hides it.
    dlg.pin.setChecked(True)
    pump(20)
    assert dlg.is_pinned() and dlg.isVisible()
    dlg.pin.setChecked(False)
    pump(20)
    assert not dlg.is_pinned() and dlg.isVisible()
    assert p.close_notes() and p._notes_dlg is None


def test_the_gitlab_link_is_the_projects_page(app, monkeypatch):
    import ui.upgrade_panel as panel
    opened = []
    monkeypatch.setattr(panel.QDesktopServices, "openUrl",
                        lambda url: opened.append(url.toString()))
    panel.open_gitlab()
    assert opened == ["https://amms.asseco.pl/gitlab/dashboard/projects/member"]


def test_the_notes_dialog_returns_the_edited_text(app):
    from ui.upgrade_panel import NotesDialog
    d = NotesDialog(None, "a")
    d.text.setPlainText("linia 1\nlinia 2\n\n\n")
    assert d.value() == "linia 1\nlinia 2\n"
    d.text.setPlainText("   \n")
    assert d.value() == ""


def test_bold_and_bigger_print_are_saved_and_shown(app):
    from PyQt6.QtGui import QFont, QTextCursor
    import ui.upgrade_panel as panel
    h = _hospital()
    p = panel.UpgradePanel(h)
    p._edit_notes()
    dlg = p._notes_dlg
    dlg.text.setPlainText("AMMS\nsystemctl stop amms")
    # No selection: the whole current line (the first one).
    cur = dlg.text.textCursor()
    cur.movePosition(QTextCursor.MoveOperation.Start)
    dlg.text.setTextCursor(cur)
    dlg.toggle_bold()
    dlg.change_size(4)
    assert dlg.bold_btn.isChecked()
    assert dlg.html() and dlg.dirty()
    dlg.save_btn.click()
    pump(50)
    plan = h.upgrade
    assert plan["notes"] == "AMMS\nsystemctl stop amms\n" and plan["notes_html"]
    assert panel.notes_rich(plan) == plan["notes_html"]
    # The preview in the panel keeps it.
    doc = p._notes_view.document()
    first = doc.begin().begin().fragment().charFormat()
    assert first.fontWeight() >= QFont.Weight.DemiBold.value
    assert first.fontPointSize() == panel.NOTES_PT + 4
    # Reopened: the formatting is back in the editor.
    assert p.close_notes()
    p._edit_notes()
    assert p._notes_dlg.html() and not p._notes_dlg.dirty()
    # "Zwykły tekst" takes it off — the notes are plain again.
    d2 = p._notes_dlg
    d2.text.selectAll()
    d2.clear_format()
    assert d2.html() == ""
    d2.save_btn.click()
    pump(50)
    assert h.upgrade["notes_html"] == ""
    assert p.close_notes()


def test_stale_formatting_gives_way_to_changed_plain_notes(app):
    import ui.upgrade_panel as panel
    from PyQt6.QtGui import QTextDocument
    doc = QTextDocument()
    doc.setPlainText("stara treść")
    plan = {"notes": "stara treść\n", "notes_html": doc.toHtml()}
    assert panel.notes_rich(plan)
    plan["notes"] = "nowa treść (scalona)\n"
    assert panel.notes_rich(plan) == ""
    assert up.normalize_plan(plan)["notes_html"] == plan["notes_html"]


def test_no_bare_background_rule_reaches_a_tooltip(window):
    """2026-11-26 (owner): tooltips of the command buttons were black boxes.
    Qt styles a tooltip with the sheets of its widget and the widget's
    parents, so a bare ``background:transparent;`` on a container made every
    tooltip inside it transparent — painted black on Windows."""
    import re
    from PyQt6.QtWidgets import QWidget

    def bare(sheet: str) -> str:
        return re.sub(r"\{[^}]*\}", "", re.sub(r"/\*.*?\*/", "", sheet or "", flags=re.S))

    offenders = set()
    for w in window.findChildren(QWidget):
        if not w.toolTip():
            continue
        p = w
        while p is not None:
            if "background" in bare(p.styleSheet()):
                offenders.add((type(p).__name__, p.objectName(), p.styleSheet()[:60]))
            p = p.parentWidget()
    assert not offenders, offenders


def test_a_pinned_notes_window_steps_down_for_a_modal_dialog(app, monkeypatch):
    """2026-11-26 (owner): pinned on top, the notes covered the modal settings
    dialog of the main window, which then blocked everything unseen."""
    from PyQt6.QtWidgets import QApplication, QDialog
    import ui.upgrade_panel as panel
    p = panel.UpgradePanel(_hospital())
    p._edit_notes()
    dlg = p._notes_dlg
    dlg.pin.setChecked(True)
    pump(20)
    assert dlg.is_pinned() and dlg.is_on_top()
    other = QDialog()
    monkeypatch.setattr(QApplication, "activeModalWidget", staticmethod(lambda: other))
    dlg._follow_modal()
    assert dlg.is_pinned() and not dlg.is_on_top()
    # Its own question ("Zapisać zmiany?") does not count.
    own = QDialog(dlg)
    monkeypatch.setattr(QApplication, "activeModalWidget", staticmethod(lambda: own))
    dlg._follow_modal()
    assert dlg.is_on_top()
    monkeypatch.setattr(QApplication, "activeModalWidget", staticmethod(lambda: None))
    dlg._follow_modal()
    assert dlg.is_on_top()
    dlg.pin.setChecked(False)
    assert not dlg.is_pinned() and not dlg.is_on_top()
    assert p.close_notes()


# ── 2026-12-08: owner's layout, moving groups and commands, hidden tabs ────

def test_the_default_buttons_follow_the_owners_layout():
    groups = up.default_plan()["groups"]
    labels = [[c["label"] for c in g["commands"]] for g in groups[:3]]
    assert labels[0] == ["Stop", "Procesy java", "Instaluj", "Start + log"]
    assert labels[1] == ["Stop", "Procesy java", "Przenieś do old",
                         "Instaluj + chmod", "Start + log"]
    assert labels[2] == ["Stop + docker down", "Procesy java", "Przenieś do old",
                         "Instaluj + chmod", "Start docker", "Start tomcat"]
    red = [[c["confirm"] for c in g["commands"]] for g in groups[:3]]
    assert red[0] == [True, False, True, False]
    assert red[1] == [True, False, True, True, True]
    assert red[2] == [True, False, True, True, True, True]
    zm = {c["label"]: c["text"] for c in groups[2]["commands"]}
    assert "docker compose up -d" in zm["Start docker"]
    assert "systemctl" not in zm["Start docker"]
    assert zm["Start tomcat"] == "systemctl start tomcat"


def test_groups_move_up_and_down(app):
    from ui.upgrade_panel import UpgradePanel
    h = _hospital()
    h.upgrade = up.default_plan()
    p = UpgradePanel(h)
    names = lambda: [g["name"].split(" (")[0] for g in h.upgrade["groups"]]  # noqa: E731
    second = p._plan["groups"][1]
    p._move_group(second, -1)
    assert names()[:2] == ["Platforma", "AMMS"]
    p._move_group(second, -1)                 # already first — nothing
    assert names()[0] == "Platforma"
    last = p._plan["groups"][-1]
    p._move_group(last, 1)                    # already last — nothing
    assert names()[-1] == "Balancer"


def test_dragging_a_command_onto_another_swaps_them(app):
    from PyQt6.QtCore import QMimeData, QPointF, Qt
    from PyQt6.QtGui import QDropEvent
    from ui.upgrade_panel import UpgradePanel, _CommandButton
    h = _hospital()
    h.upgrade = up.default_plan()
    h.upgrade["groups"][0]["machines"] = [h.machines[0].id]
    p = UpgradePanel(h)
    g = h.upgrade["groups"][0]
    btns = {b.text(): b for b in p.findChildren(_CommandButton)
            if b._gid == g["id"]}
    stop, start = btns["Stop"], btns["Start + log"]
    mime = QMimeData()
    mime.setData(_CommandButton.MIME, f"{g['id']}\n{stop._cid}".encode())
    ev = QDropEvent(QPointF(5, 5), Qt.DropAction.MoveAction, mime,
                    Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
    start.dropEvent(ev)
    pump(50)
    g = h.upgrade["groups"][0]                # the panel saves a copy
    assert [c["label"] for c in g["commands"]] == \
        ["Start + log", "Procesy java", "Instaluj", "Stop"]
    # A command of another group is not taken.
    other = h.upgrade["groups"][1]
    mime2 = QMimeData()
    mime2.setData(_CommandButton.MIME,
                  f"{other['id']}\n{other['commands'][0]['id']}".encode())
    target = next(b for b in p.findChildren(_CommandButton)
                  if b._gid == g["id"] and b.text() == "Instaluj")
    target.dropEvent(QDropEvent(QPointF(5, 5), Qt.DropAction.MoveAction, mime2,
                                Qt.MouseButton.LeftButton,
                                Qt.KeyboardModifier.NoModifier))
    pump(50)
    g = h.upgrade["groups"][0]
    assert [c["label"] for c in g["commands"]] == \
        ["Start + log", "Procesy java", "Instaluj", "Stop"]


def test_the_upgrade_and_si_tabs_can_be_hidden(window):
    import config
    tabs = window._left_tabs
    shown = lambda: [tabs.tabText(i) for i in range(tabs.count())  # noqa: E731
                     if tabs.isTabVisible(i)]
    assert shown() == ["Maszyny", "Pliki", "Aktualizacja AMMS", "SI"]
    tabs.setCurrentWidget(window._upgrade_panel)
    window._tab_actions["upgrade"].setChecked(False)
    assert shown() == ["Maszyny", "Pliki", "SI"]
    assert tabs.currentWidget() is window._env_panel
    window._tab_actions["si"].setChecked(False)
    assert shown() == ["Maszyny", "Pliki"]
    assert config.load_remote_tabs() == {"upgrade": False, "si": False}
    window._tab_actions["si"].setChecked(True)
    assert shown() == ["Maszyny", "Pliki", "SI"]
    assert config.load_remote_tabs() == {"upgrade": False, "si": True}


def test_hidden_tabs_stay_hidden_in_a_new_window(app, tmp_path):
    import config
    from crypto import encrypt
    from ui.remote_window import RemoteWindow
    config.save_remote_tab("si", False)
    h = _hospital()
    path = tmp_path / "t.vault"
    path.write_bytes(encrypt(models.to_dict([h]), "p"))
    w = RemoteWindow(str(path), "p", models.from_dict(models.to_dict([h])))
    try:
        tabs = w._left_tabs
        assert not tabs.isTabVisible(tabs.indexOf(w._si_panel))
        assert tabs.isTabVisible(tabs.indexOf(w._upgrade_panel))
        assert not w._tab_actions["si"].isChecked()
    finally:
        w.close_without_asking()
        pump(50)

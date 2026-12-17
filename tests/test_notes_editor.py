"""2026-12-17 (owner): the hospital notes — "ciężko się przewija po tym polu;
chciałbym otworzyć je w odrębnym okienku do łatwego przeglądu i edycji, z
narzędziami tekstowymi"."""

import os
import sys

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))
_PARENT = os.path.dirname(_HERE)
if _PARENT not in sys.path:
    sys.path.insert(0, _PARENT)

import ui.notes_editor as ne  # noqa: E402


@pytest.fixture(scope="module")
def app():
    from PyQt6.QtWidgets import QApplication
    return QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def _private(tmp_path, monkeypatch):
    monkeypatch.setenv("HH_DATA_DIR", str(tmp_path / "hh_data"))


def pump():
    from PyQt6.QtWidgets import QApplication
    for _ in range(5):
        QApplication.processEvents()


# ══════════════════════════════════════════════════════════════════════════
# Pure line operations
# ══════════════════════════════════════════════════════════════════════════

def test_bullets_and_headings_toggle():
    assert ne.toggle_bullets(["a", "", "  b"]) == ["- a", "", "  - b"]
    assert ne.toggle_bullets(["- a", "", "  - b"]) == ["a", "", "  b"]
    assert ne.toggle_bullets(["1. a", "b"]) == ["1. a", "- b"]
    assert ne.toggle_heading(["Serwery"]) == ["# Serwery"]
    assert ne.toggle_heading(["# Serwery"]) == ["Serwery"]


def test_indent_sort_unique_trim():
    assert ne.indent_lines(["a", "", "b"]) == ["  a", "", "  b"]
    assert ne.outdent_lines(["  a", "\tb", "c"]) == ["a", "b", "c"]
    assert ne.sort_lines(["b", "", "Ą", "a"]) == ["a", "b", "Ą", ""]
    assert ne.unique_lines(["x", "y", " x ", "", ""]) == ["x", "y", "", ""]
    assert ne.trim_lines(["a  ", "b\t"]) == ["a", "b"]
    assert ne.drop_empty_lines(["a", " ", "b"]) == ["a", "b"]


def test_list_continuation():
    assert ne.next_list_prefix("- a") == ("- ", False)
    assert ne.next_list_prefix("  * a") == ("  * ", False)
    assert ne.next_list_prefix("9. a") == ("10. ", False)
    assert ne.next_list_prefix("2) a") == ("3) ", False)
    assert ne.next_list_prefix("[x] zrobione") == ("[ ] ", False)
    assert ne.next_list_prefix("- ") == ("- ", True)
    assert ne.next_list_prefix("zwykły tekst") is None


def test_headings_for_the_sections():
    text = "# Kontakty\nx\n## VPN\n== Historia ==\nnie # nagłówek\n#bez spacji"
    assert ne.headings(text) == [(0, 1, "Kontakty"), (2, 2, "VPN"), (3, 1, "Historia")]


def test_marks_ips_not_versions_and_links():
    assert [m.group(0) for m in ne.IP_RE.finditer("192.0.2.10:8080 i 6.10.07.75")] == \
        ["192.0.2.10:8080"]
    assert [m.group(0) for m in ne.URL_RE.finditer("zob. https://x.example/a?b=1.")] == \
        ["https://x.example/a?b=1"]


# ══════════════════════════════════════════════════════════════════════════
# The field
# ══════════════════════════════════════════════════════════════════════════

def key(edit, k, mods=None):
    from PyQt6.QtCore import Qt
    from PyQt6.QtGui import QKeyEvent
    from PyQt6.QtCore import QEvent
    mods = mods or Qt.KeyboardModifier.NoModifier
    edit.keyPressEvent(QKeyEvent(QEvent.Type.KeyPress, k, mods))


def end(edit):
    from PyQt6.QtGui import QTextCursor
    cur = edit.textCursor()
    cur.movePosition(QTextCursor.MoveOperation.End)
    edit.setTextCursor(cur)


def test_enter_continues_and_ends_a_list(app):
    from PyQt6.QtCore import Qt
    e = ne.NotesEdit()
    e.setPlainText("- pierwszy")
    end(e)
    key(e, Qt.Key.Key_Return)
    e.insertPlainText("drugi")
    key(e, Qt.Key.Key_Return)
    key(e, Qt.Key.Key_Return)                       # empty item: the list ends
    assert e.toPlainText() == "- pierwszy\n- drugi\n"
    e.setPlainText("1. a")
    end(e)
    key(e, Qt.Key.Key_Return)
    assert e.toPlainText() == "1. a\n2. "


def test_tab_indents_selected_lines_and_undo_is_one_step(app):
    from PyQt6.QtCore import Qt
    e = ne.NotesEdit()
    e.setPlainText("a\nb\nc")
    e.selectAll()
    key(e, Qt.Key.Key_Tab)
    assert e.toPlainText() == "  a\n  b\n  c"
    key(e, Qt.Key.Key_Backtab)
    assert e.toPlainText() == "a\nb\nc"
    e.undo()
    assert e.toPlainText() == "  a\n  b\n  c"


def test_move_and_duplicate_lines(app):
    from PyQt6.QtCore import Qt
    e = ne.NotesEdit()
    e.setPlainText("a\nb\nc")
    cur = e.textCursor()
    cur.setPosition(0)
    e.setTextCursor(cur)
    key(e, Qt.Key.Key_Down, Qt.KeyboardModifier.AltModifier)
    assert e.toPlainText() == "b\na\nc"
    key(e, Qt.Key.Key_Down, Qt.KeyboardModifier.AltModifier)
    assert e.toPlainText() == "b\nc\na"
    key(e, Qt.Key.Key_Down, Qt.KeyboardModifier.AltModifier)    # already last
    assert e.toPlainText() == "b\nc\na"
    key(e, Qt.Key.Key_D, Qt.KeyboardModifier.ControlModifier)
    assert e.toPlainText() == "b\nc\na\na"


def test_tidy_on_whole_text_without_selection(app):
    e = ne.NotesEdit()
    e.setPlainText("b\na\nb")
    e.replace_lines(ne.unique_lines, whole_if_none=True)
    assert e.toPlainText() == "b\na"
    e.replace_lines(ne.sort_lines, whole_if_none=True)
    assert e.toPlainText() == "a\nb"


def test_find_count_next_and_replace_all(app):
    ed = ne.NotesEditor("IP 192.0.2.1\nip 192.0.2.2\nIP zapasowe")
    ed.show()
    bar = ed.findbar
    bar.open_bar()
    bar.find.setText("ip")
    pump()
    assert len(bar.matches()) == 3 and bar.count.text() == "1 z 3"
    bar.step(True)
    assert bar.count.text() == "2 z 3"
    bar.case.setChecked(True)
    assert len(bar.matches()) == 1
    bar.case.setChecked(False)
    bar.replace.setText("adres")
    assert bar.replace_all() == 3
    assert ed.text() == "adres 192.0.2.1\nadres 192.0.2.2\nadres zapasowe"
    ed.edit.undo()                                  # one step back
    assert ed.text().count("adres") == 0
    bar.find.setText("brak-takiego")
    assert bar.count.text() == "brak"


def test_sections_list_and_jump(app):
    ed = ne.NotesEditor("# A\n" + "x\n" * 80 + "# B\ny")
    ed.resize(700, 400)
    ed.show()
    pump()
    assert [ed.outline.item(i).text() for i in range(ed.outline.count())] == ["A", "B"]
    assert not ed._side.isHidden()
    ed._jump(ed.outline.item(1))
    assert ed.edit.textCursor().blockNumber() == 81
    ed.edit.setPlainText("bez sekcji")
    ed._refresh_outline()
    assert ed._side.isHidden()


def test_view_state_round_trip(app):
    ed = ne.NotesEditor("x")
    ed.apply_view({"wrap": False, "numbers": True, "mono": True, "outline": False, "zoom": 2})
    assert ed.view_state() == {"wrap": False, "numbers": True, "mono": True,
                               "outline": False, "zoom": 2}
    assert ed.edit.line_numbers() and ed.edit.number_width() > 0


def test_status_line(app):
    ed = ne.NotesEditor("ala ma\nkota")
    assert "2 wiersze" in ed.status.text() and "3 słowa" in ed.status.text()


# ══════════════════════════════════════════════════════════════════════════
# The hospital view: the field and its window
# ══════════════════════════════════════════════════════════════════════════

@pytest.fixture
def win(app, tmp_path, monkeypatch):
    import models
    from ui import main_window as mw
    monkeypatch.setattr(mw, "load_hospital_sort_order", lambda: "none", raising=False)
    a = models.Hospital(name="Szpital A", notes="# Serwery\n- 192.0.2.10")
    b = models.Hospital(name="Szpital B", notes="")
    w = mw.MainWindow(str(tmp_path / "never.vault"), "pw", [a, b])
    w._hospital_list.setCurrentRow(0)
    yield w
    w._detail_panel.close_note_windows()
    w._unsaved = False


def test_the_window_edits_the_hospital_as_you_type(win):
    dp = win._detail_panel
    h = dp.current_hospital
    changed = []
    dp.data_changed.connect(lambda: changed.append(1))
    dp._open_notes_window()
    w = dp._note_windows[id(h)]
    assert w.editor.text() == h.notes and "Szpital A" in w.windowTitle()
    # The field: read-only while the window edits.
    assert dp._notes_edit.isReadOnly() and "osobnym oknie" in dp._notes_info.text()
    w.editor.edit.setPlainText("# Serwery\n- 192.0.2.10\n- 192.0.2.11")
    w.flush()
    assert h.notes.endswith("192.0.2.11") and changed
    assert dp._notes_edit.toPlainText() == h.notes
    # Open again: the same window.
    dp._open_notes_window()
    assert len(dp._note_windows) == 1
    w.close()
    pump()
    assert not dp._note_windows and not dp._notes_edit.isReadOnly()


def test_closing_flushes_what_was_typed(win):
    dp = win._detail_panel
    h = dp.current_hospital
    dp._open_notes_window()
    w = dp._note_windows[id(h)]
    w.editor.edit.setPlainText("ostatnie słowo")       # timer not yet fired
    w.close()
    assert h.notes == "ostatnie słowo"


def test_ctrl_s_in_the_window_saves_the_vault(win, monkeypatch):
    dp = win._detail_panel
    saved = []
    monkeypatch.setattr(win, "_save", lambda: saved.append(1) or True)
    dp._open_notes_window()
    w = dp._note_windows[id(dp.current_hospital)]
    w._on_save = win._save
    w._save()
    assert saved


def test_another_hospital_and_another_vault(win):
    import models
    dp = win._detail_panel
    a = dp.current_hospital
    dp._open_notes_window()
    win._hospital_list.setCurrentRow(1)              # B: its own notes, editable
    assert dp.current_hospital is not a and not dp._notes_edit.isReadOnly()
    assert id(a) in dp._note_windows                  # A's window stays
    dp.show_hospital(models.Hospital(name="Z innego vaulta"), [models.Hospital(name="X")])
    assert not dp._note_windows                        # another vault: closed


def test_the_field_grows_with_the_text(win):
    dp = win._detail_panel
    win.show()
    pump()
    short = dp._notes_edit.height()
    dp._notes_edit.setPlainText("\n".join(f"wiersz {i}" for i in range(12)))
    pump()
    assert dp._notes_edit.height() > short
    dp._notes_edit.setPlainText("\n".join(f"wiersz {i}" for i in range(200)))
    pump()
    tall = dp._notes_edit.height()
    assert tall <= 15 * dp._notes_edit.fontMetrics().lineSpacing() + 40   # then scrolls
    win.hide()


def test_portable_notes_dialog_uses_the_editor(app):
    from ui.remote_panel import _NotesDialog
    d = _NotesDialog(None, "Szpital A", "# A\n- x")
    assert isinstance(d._editor, ne.NotesEditor) and d.text() == "# A\n- x"
    d._edit.setPlainText("nowe")
    assert d.text() == "nowe"


def test_a_save_takes_the_last_keystrokes_of_the_window(win):
    dp = win._detail_panel
    h = dp.current_hospital
    dp._open_notes_window()
    w = dp._note_windows[id(h)]
    w.editor.edit.setPlainText("wpisane przed chwilą")     # the timer still waits
    win.flush_notes()
    assert h.notes == "wpisane przed chwilą" and win._unsaved
    import inspect
    import main
    src = inspect.getsource(main)
    assert src.count("flush_notes") >= 2                # before both questions

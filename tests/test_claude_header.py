"""2026-12-17 (owner): the header of "Wsparcie Claude" fits any width — the
buttons were squeezed ("a żyw", "pamię") and the title cut ("Wsparcie Cl")
when the panel got narrow — and the minimum width of the panel stays."""

import os
import sys

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))
_PARENT = os.path.dirname(_HERE)
if _PARENT not in sys.path:
    sys.path.insert(0, _PARENT)

if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
from test_panel_link import FakeApi, FakeProcess, FakeServer, FakeStore, Target, wait  # noqa: E402


@pytest.fixture(scope="module")
def app():
    from PyQt6.QtWidgets import QApplication
    return QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def _private(tmp_path, monkeypatch):
    monkeypatch.setenv("HH_DATA_DIR", str(tmp_path / "hh_data"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude_cfg"))
    import panel_link as pl
    monkeypatch.setattr(pl, "configured", lambda: True)


def make(linked=False):
    from ui.claude_panel import ClaudeSupportPanel
    api = FakeApi()
    p = ClaudeSupportPanel(Target(), process_factory=FakeProcess, server_factory=FakeServer,
                           find_claude=lambda: "c", store=FakeStore(),
                           title_maker=lambda m, l: "Kopie RMAN", hospital="Szpital", panel_api=api)
    p.start()
    if linked:
        p._save_thread()
        p.link_panel("c1")
        assert wait(lambda: p._panel_linked())
        p._panel_new = 12
        p._panel_show()
    return p


def pump():
    from PyQt6.QtWidgets import QApplication
    for _ in range(5):
        QApplication.processEvents()


def test_the_panel_keeps_its_minimum_width(app):
    p = make()
    assert p.minimumWidth() == 320
    assert p._header.minimumSizeHint().width() == 0
    p.end()


@pytest.mark.parametrize("linked", [False, True])
def test_nothing_is_squeezed_at_any_width(app, linked):
    p = make(linked)
    p.setMinimumWidth(0)
    p.show()
    words = {b: b.text() for b in p._header.tools() + [p._btn_end]}
    steps = []
    # From "everything fits" (counted — fonts differ between machines and
    # after other tests) down to far below the panel's minimum.
    p.resize(1600, 400)
    pump()
    full = p._header.needed(0) + p.width() - p._header.width() + 4
    for width in (full, 560, 480, 420, 380, 340, 320, 290, 260, 230):
        p.resize(width, 400)
        pump()
        h = p._header
        steps.append(h.step())
        assert h.needed(h.step()) <= h.width() or h.step() == len(h.STEPS) - 1, width
        for b in h.tools() + [p._btn_end]:
            if b.isHidden():
                continue
            # Never squeezed: as wide as it asks; inside the header.
            assert b.width() >= b.sizeHint().width(), (width, b.text())
            assert b.width_for(b.iconic()) == b.sizeHint().width(), b.text()
            right = b.mapTo(h, b.rect().topRight()).x()
            assert right <= h.width(), (width, b.text())
        # The words stay in the buttons whatever is shown.
        assert {b: b.text() for b in words} == words
    assert steps == sorted(steps), steps             # narrower — never wider
    assert steps[0] == 0 and steps[-1] >= 2
    p.end()


def test_the_title_shortens_and_comes_back(app):
    p = make(linked=True)
    p.setMinimumWidth(0)
    p.show()
    p.resize(200, 400)
    pump()
    assert p._header.title_text() in ("Claude", "")
    p.resize(1600, 400)
    pump()
    assert p._header.title_text() == "Wsparcie Claude" and p._header.step() == 0
    p.end()


def test_a_longer_word_refits(app):
    p = make()
    p.show()
    p.resize(900, 400)
    pump()
    extra = p.width() - p._header.width()
    p.resize(p._header.needed(0) + extra + 4, 400)     # words just fit
    pump()
    assert p._header.step() == 0
    p._btn_save.setText("Nadaję nazwę…")               # longer: icons now
    pump()
    assert p._header.step() > 0
    p.end()


def test_badge_and_warning_make_room(app):
    p = make(linked=True)
    b = p._btn_panel
    assert b.badge() == "12" and b.property("badged")
    plain = b.width_for(True)
    b.set_badge("")
    assert b.width_for(True) < plain
    b.set_badge("", warning=True)
    assert b.warning() and b.property("badged")
    p.end()


def test_saved_is_shown_as_a_state(app):
    p = make()
    p._save_thread()
    assert not p._btn_save.isEnabled() and p._btn_save.property("accent")
    assert p._btn_save.text() in ("Zapamiętano", "Nadaję nazwę…")
    p.end()


# ══════════════════════════════════════════════════════════════════════════
# The chooser
# ══════════════════════════════════════════════════════════════════════════

def chats(hospital, search=""):
    rows = [{"id": "c1", "tytul": "Kopie RMAN Śrem", "ta_placowka": True, "placowka": "Szpital",
             "sprawa": "RMAN", "zmieniono": "2026-12-17 09:00:00", "watki": ["T1", "x", "y"]},
            {"id": "c2", "tytul": "Wolne logowanie", "placowka": "Inny", "zmieniono": "2025-01-02 10:00:00",
             "watki": []}]
    return [r for r in rows if search.lower() in r["tytul"].lower()]


def open_chooser(api_chats=chats, current=None):
    from ui.panel_chooser import PanelChooser

    class Api:
        pass
    api = Api()
    api.chats = api_chats
    d = PanelChooser(None, "Szpital", api, thread_id="T1", thread_title="Kopie RMAN",
                     machine="192.0.2.15", current=current)
    assert wait(lambda: d._box and not d._poll.isActive())
    return d


def test_chooser_sections_pills_and_default(app):
    from PyQt6.QtCore import Qt
    from PyQt6.QtWidgets import QLabel
    d = open_chooser()
    data = [d._list.item(i).data(Qt.ItemDataRole.UserRole) for i in range(d._list.count())]
    assert data == ["nowa", None, "c1", None, "c2"]          # sections between
    assert d._selected() == "c1" and d._ok.text() == "Połącz" and d._ok.isEnabled()
    texts = [lbl.text() for lbl in d.findChildren(QLabel)]
    assert "połączony" in texts and "2 wątki HH" in texts     # this thread not counted
    assert any(t.startswith("TA PLACÓWKA") for t in texts)
    assert "2 rozmowy · 1 z tej placówki" == d._count.text()
    d._list.setCurrentRow(0)
    assert d._ok.text() == "Utwórz i połącz"
    d._accept()
    assert d.chosen == "nowa"


def test_chooser_current_cannot_be_chosen_again(app):
    d = open_chooser(current="c1")
    assert d._selected() == "c1" and not d._ok.isEnabled() and d._ok.text() == "Już połączony"


def test_chooser_error_and_empty(app):
    import panel_link as pl

    def down(h, s=""):
        raise pl.PanelError("Panel odrzucił klucz HospitalHub.", 401)
    d = open_chooser(down)
    assert d._pages.currentWidget() is d._msg and "odrzucił klucz" in d._msg_text.text()
    assert not d._btn_retry.isHidden() and not d._ok.isEnabled()
    e = open_chooser(lambda h, s="": [])
    assert e._selected() == "nowa" and e._ok.text() == "Utwórz i połącz"


def test_when_words():
    from datetime import date
    from ui.panel_chooser import when, threads_word
    today = date(2026, 12, 17)
    assert when("2026-12-17 09:05:00", today) == "dziś 09:05"
    assert when("2026-12-16 14:20:00", today) == "wczoraj 14:20"
    assert when("2026-03-02 08:00:00", today) == "02.03 08:00"
    assert when("2025-03-02 08:00:00", today) == "02.03.2025"
    assert [threads_word(n) for n in (1, 2, 5, 12, 22)] == \
        ["1 wątek HH", "2 wątki HH", "5 wątków HH", "12 wątków HH", "22 wątki HH"]

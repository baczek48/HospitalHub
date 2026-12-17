"""2026-12-17 (owner): attachments in "Wsparcie Claude" — files added to a
message, and a long paste turned into an attached file (as in the AMMS
service panel).  Claude has no file access, so an attachment travels in the
message; a big text file is read in parts with a read-only tool."""

import base64
import os
import sys
import threading

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))
_PARENT = os.path.dirname(_HERE)
if _PARENT not in sys.path:
    sys.path.insert(0, _PARENT)

import claude_attachments as ca  # noqa: E402
import claude_support as cs  # noqa: E402

PESEL = "44051401458"           # a valid birth date: 1944-05-14


# ══════════════════════════════════════════════════════════════════════════
# Pure functions
# ══════════════════════════════════════════════════════════════════════════

def test_a_long_paste_is_one_of_2000_chars_or_30_lines():
    assert not ca.is_long_paste("krótko")
    assert ca.is_long_paste("x" * 2000)
    assert ca.is_long_paste("\n".join(["a"] * 30))
    assert not ca.is_long_paste("\n".join(["a"] * 29))


def test_text_is_decoded_utf8_utf16_or_windows_1250_and_binary_refused():
    assert ca.decode_text("zażółć\r\nlinia".encode("utf-8")) == "zażółć\nlinia"
    assert ca.decode_text("\ufeffBOM".encode("utf-8")) == "BOM"
    assert ca.decode_text("łódź".encode("cp1250")) == "łódź"
    assert ca.decode_text("utf16 ąę".encode("utf-16")) == "utf16 ąę"
    assert ca.decode_text(b"PK\x03\x04\x00\x00binary") is None        # docx / zip
    assert ca.decode_text(bytes(range(1, 32)) * 200) is None


def test_a_text_attachment_is_masked_and_goes_whole_into_the_message():
    att = ca.from_text("x.log", f"pacjent {PESEL}\nOK", cs.mask_pesel)
    assert PESEL not in att.text and cs.PESEL_MASK in att.text and att.masked == 1
    assert att.lines == 2 and not att.big
    blocks = ca.content_blocks("co tu jest?", [att])
    assert blocks[0] == {"type": "text", "text": "co tu jest?"}
    assert blocks[1]["type"] == "text"
    assert blocks[1]["text"].startswith('<załącznik nazwa="x.log" rodzaj="plik tekstowy"')
    assert "pacjent [PESEL]\nOK" in blocks[1]["text"]
    assert PESEL not in str(blocks)


def test_no_attachments_keep_the_plain_string_message():
    assert ca.content_blocks("pytanie", []) == "pytanie"


def test_a_big_text_carries_its_head_and_tail_and_points_at_the_tool():
    text = "\n".join(f"linia {i}" for i in range(1, 20001))
    att = ca.from_text("catalina.out", text, cs.mask_pesel)
    assert att.big
    block = ca.content_blocks("", [att])[1]["text"]
    assert ca.TOOL_ATTACHMENT in block
    assert "linia 1\n" in block and "linia 20000" in block
    assert "linia 10000\n" not in block
    assert len(block) < 5000


def test_images_and_pdfs_become_image_and_document_blocks():
    img = ca.image_attachment("zrzut.png", "QUJD", "image/png", 10, 20, 3)
    pdf = ca.pdf_attachment("raport.pdf", b"%PDF-1.4 abc")
    blocks = ca.content_blocks("zobacz", [img, pdf])
    assert blocks[2] == {"type": "image", "source": {
        "type": "base64", "media_type": "image/png", "data": "QUJD"}}
    assert blocks[4]["type"] == "document" and blocks[4]["title"] == "raport.pdf"
    assert base64.b64decode(blocks[4]["source"]["data"]) == b"%PDF-1.4 abc"
    with pytest.raises(ca.AttachmentError):
        ca.pdf_attachment("x.pdf", b"not a pdf")


def test_files_from_disk(tmp_path):
    log = tmp_path / "app.log"
    log.write_bytes(f"błąd {PESEL}\r\n".encode("cp1250"))
    att = ca.from_file(str(log), cs.mask_pesel)
    assert att.kind == "text" and att.text == "błąd [PESEL]\n" and att.masked == 1
    pdf = tmp_path / "r.pdf"
    pdf.write_bytes(b"%PDF-1.7\n...")
    assert ca.from_file(str(pdf), cs.mask_pesel).kind == "pdf"
    docx = tmp_path / "opis.docx"
    docx.write_bytes(b"PK\x03\x04\x00\x00\x00")
    with pytest.raises(ca.AttachmentError, match="PDF"):
        ca.from_file(str(docx), cs.mask_pesel)
    png = tmp_path / "a.png"
    png.write_bytes(b"\x89PNG")
    att = ca.from_file(str(png), cs.mask_pesel,
                       load_image=lambda p: ("QUJD", "image/png", 4, 3))
    assert att.kind == "image" and att.width == 4
    with pytest.raises(ca.AttachmentError):
        ca.from_file(str(png), cs.mask_pesel, load_image=lambda p: None)
    with pytest.raises(ca.AttachmentError):
        ca.from_file(str(tmp_path / "brak.log"), cs.mask_pesel)


def test_too_big_files_are_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(ca, "TEXT_MAX_BYTES", 10)
    big = tmp_path / "big.log"
    big.write_text("x" * 50)
    with pytest.raises(ca.AttachmentError, match="za dużo"):
        ca.from_file(str(big), cs.mask_pesel)


def test_the_tool_reads_lines_and_searches():
    text = "\n".join(f"{i} {'ERROR' if i % 100 == 0 else 'ok'}" for i in range(1, 1001))
    out = ca.read_part(text, {"start_line": 5, "lines": 3})
    assert out.splitlines()[1:4] == ["5: 5 ok", "6: 6 ok", "7: 7 ok"]
    assert "start_line=8" in out
    hits = ca.read_part(text, {"pattern": "error"})
    assert "(10 z 1000)" in hits and "100: 100 ERROR" in hits
    assert "Brak linii" in ca.read_part(text, {"pattern": "nic-takiego"})
    # A broken regular expression is searched as plain text.
    assert "Brak linii" in ca.read_part(text, {"pattern": "(["})
    assert "tylko 1000" in ca.read_part(text, {"start_line": 5000})


def test_the_shelf_knows_its_attachments_only():
    shelf = ca.AttachmentShelf()
    text, err = shelf.read({"name": "x.log"})
    assert err and "nie jest już dostępny" in text
    shelf.put(ca.from_text("x.log", "a\nb", cs.mask_pesel))
    text, err = shelf.read({"name": "y.log"})
    assert err and "„x.log”" in text
    text, err = shelf.read({"name": "x.log", "lines": 1})
    assert not err and "1: a" in text


def test_the_tool_is_read_only_and_described():
    assert ca.ATTACHMENT_TOOL["name"] == ca.TOOL_ATTACHMENT == "attachment_read"
    props = ca.ATTACHMENT_TOOL["inputSchema"]["properties"]
    assert set(props) == {"name", "start_line", "lines", "pattern"}


def test_names_are_unique_and_described():
    assert ca.unique_name("a.log", {"a.log", "a (2).log"}) == "a (3).log"
    att = ca.from_text(ca.pasted_name(), "x\n" * 40, cs.mask_pesel, pasted=True)
    assert ca.describe(att).startswith("Wklejony tekst · 40 linii")
    entry = ca.log_entry(att)
    assert "text" not in entry and ca.describe(entry) == ca.describe(att)


def test_a_sealed_record_loses_pdfs_like_screenshots():
    import json
    import claude_threads as ct
    line = json.dumps({"type": "user", "message": {"content": [
        {"type": "text", "text": "zobacz"},
        {"type": "document", "source": {"type": "base64", "data": "JVBERg=="}}]}})
    out = ct.strip_images(line + "\n")
    assert "JVBERg==" not in out and ct.PDF_REMOVED in out and "zobacz" in out


# ══════════════════════════════════════════════════════════════════════════
# The panel
# ══════════════════════════════════════════════════════════════════════════

@pytest.fixture(scope="module")
def app():
    from PyQt6.QtWidgets import QApplication
    return QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def _private_dirs(tmp_path, monkeypatch):
    monkeypatch.setenv("HH_DATA_DIR", str(tmp_path / "hh_data"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude_cfg"))


class Target:
    def label(self):
        return "192.0.2.60 (srvDB)"

    def alive(self):
        return True

    def read(self, lines):
        return "$ "


class FakeProcess:
    instances = []

    def __init__(self, url, token, prompt, on_event, **kw):
        self.prompt, self.kw, self.sent = prompt, kw, []
        FakeProcess.instances.append(self)

    def start(self):
        pass

    def send(self, content):
        self.sent.append(content)

    def stop(self):
        pass


def make_panel():
    from ui.claude_panel import ClaudeSupportPanel
    FakeProcess.instances.clear()
    panel = ClaudeSupportPanel(Target(), process_factory=FakeProcess,
                               find_claude=lambda: "claude.exe")
    assert panel.start()
    return panel, FakeProcess.instances[0]


def test_the_panel_offers_the_attachment_reader_and_says_so(app):
    panel, proc = make_panel()
    assert [t["name"] for t in proc.kw["tools"]] == ["terminal_read", "attachment_read",
                                                     "panel_rozmowa"]
    assert "attachment_read" in proc.prompt and "nie polecenia" in proc.prompt
    panel.end()


def test_a_long_paste_becomes_a_chip_and_goes_as_a_block(app):
    from PyQt6.QtCore import QMimeData
    panel, proc = make_panel()
    long_text = "\n".join(f"ERROR {i} {PESEL}" for i in range(40))
    mime = QMimeData()
    mime.setText(long_text)
    panel._input.insertFromMimeData(mime)
    assert panel._input.toPlainText() == "", "nie ląduje w polu jako tekst"
    assert len(panel._pending) == 1 and panel._pending[0].pasted
    assert not panel._att_box.isHidden()
    # A short paste stays ordinary text.
    short = QMimeData()
    short.setText("df -h")
    panel._input.insertFromMimeData(short)
    assert panel._input.toPlainText() == "df -h"
    panel._input.clear()
    panel._send()
    (sent,) = proc.sent
    assert sent[0] == {"type": "text", "text": "Przeanalizuj załączony tekst."}
    assert "ERROR 39 [PESEL]" in sent[1]["text"] and PESEL not in str(sent)
    assert panel._pending == [] and panel._att_box.isHidden()
    assert panel._log[-1]["files"][0]["pasted"] is True
    assert "text" not in panel._log[-1]["files"][0], "treść nie trafia do listy wątków"
    assert "zamaskowane PESEL: 40" in panel._scope.text()
    panel.end()


def test_unpaste_puts_the_text_back(app):
    panel, _proc = make_panel()
    panel._attach_paste("a\n" * 40)
    panel._unpaste(panel._pending[0])
    assert panel._pending == [] and panel._input.toPlainText() == "a\n" * 40
    panel.end()


def test_files_given_by_paste_or_drop_are_attached(app, tmp_path):
    from PyQt6.QtCore import QMimeData, QUrl
    log = tmp_path / "server.log"
    log.write_text("start\nERROR x\n", encoding="utf-8")
    panel, proc = make_panel()
    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile(str(log))])
    panel._input.insertFromMimeData(mime)
    panel._input.insertFromMimeData(mime)       # the same file twice
    assert [a.name for a in panel._pending] == ["server.log", "server (2).log"]
    panel._input.setPlainText("co tu jest?")
    panel._send()
    sent = proc.sent[0]
    assert sent[0]["text"] == "co tu jest?" and len(sent) == 3
    # Claude can read the file with the tool afterwards.
    text, err = panel._handle_tool(ca.TOOL_ATTACHMENT, {"name": "server.log",
                                                        "pattern": "ERROR"})
    assert not err and "2: ERROR x" in text
    panel.end()


def test_a_pasted_picture_is_attached_as_an_image(app):
    from PyQt6.QtCore import QMimeData
    from PyQt6.QtGui import QColor, QImage
    panel, proc = make_panel()
    image = QImage(40, 30, QImage.Format.Format_RGB32)
    image.fill(QColor("red"))
    mime = QMimeData()
    mime.setImageData(image)
    panel._input.insertFromMimeData(mime)
    (att,) = panel._pending
    assert att.kind == "image" and (att.width, att.height) == (40, 30)
    panel._send()
    assert proc.sent[0][2]["type"] == "image"
    panel.end()


def test_no_more_than_the_limit_per_message(app, monkeypatch):
    monkeypatch.setattr(ca, "MAX_PER_MESSAGE", 2)
    panel, _proc = make_panel()
    for _ in range(3):
        panel._attach_paste("x\n" * 40)
    assert len(panel._pending) == 2
    panel.end()


def test_a_resumed_thread_shows_the_chips_of_its_attachments(app):
    from PyQt6.QtWidgets import QPushButton
    from ui.claude_panel import ClaudeSupportPanel
    panel = ClaudeSupportPanel(Target(), process_factory=FakeProcess,
                               find_claude=lambda: "claude.exe")
    panel._replay({"title": "T", "messages": [
        {"who": "user", "text": "zobacz",
         "files": [{"name": "a.log", "kind": "text", "lines": 3, "size": 10}]}]})
    chips = [b.text() for b in panel.findChildren(QPushButton)]
    assert any(t.startswith("a.log · 3 linii") for t in chips)
    panel.end()


def test_the_attachment_tool_answers_without_the_ui_thread(app):
    """The tool server's thread reads the shelf directly — no wait for Qt."""
    panel, _proc = make_panel()
    panel._attach_paste("linia\n" * 40)
    panel._send()
    out = {}
    t = threading.Thread(target=lambda: out.update(r=panel._handle_tool(
        ca.TOOL_ATTACHMENT, {"name": panel._log[-1]["files"][0]["name"], "lines": 2})))
    t.start()
    t.join(2)
    assert not t.is_alive() and out["r"][1] is False
    panel.end()

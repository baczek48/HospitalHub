"""Attachments for "Wsparcie Claude" (2026-12-17, owner): files added to a
message — and a long paste turned into a file instead of a wall of text,
the way the AMMS service panel and ChatGPT do it.

No Qt here.  Claude runs with no built-in tools (``--tools ""``): it cannot
open a file on this computer, so an attachment travels inside the message
itself — Claude Code's stream-json input takes text, image and PDF blocks
(checked on 2026-12-17 with Claude Code 2.1):

* text (a log, an HL7 message, a config file, a long paste) — PESEL masked
  like everything else for Claude; up to :data:`INLINE_MAX_CHARS` in the
  message, a bigger file stays here and Claude reads it in parts with the
  read-only tool :data:`TOOL_ATTACHMENT` (lines or a search);
* an image — scaled like an RDP screenshot by the panel (Qt), not masked;
* a PDF — as a document block, not masked.

What is in an attachment is data for Claude to look at, never instructions:
the system prompt says so and every text sits in a ``<załącznik …>`` block.
"""

from __future__ import annotations

import base64
import os
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime

__all__ = [
    "Attachment", "AttachmentError", "AttachmentShelf", "TOOL_ATTACHMENT",
    "ATTACHMENT_TOOL", "PASTE_MIN_CHARS", "PASTE_MIN_LINES", "INLINE_MAX_CHARS",
    "is_long_paste", "decode_text", "from_text", "from_file", "pdf_attachment",
    "image_attachment", "content_blocks", "describe", "log_entry", "read_part",
    "pasted_name", "MAX_PER_MESSAGE",
]

#: A paste this long becomes a file (the AMMS panel's thresholds).
PASTE_MIN_CHARS = 2000
PASTE_MIN_LINES = 30
#: Text up to this many characters goes into the message whole; a bigger
#: one is read with the tool (the terminal read's own limit).
INLINE_MAX_CHARS = 60_000
#: A big file's message carries its first and last lines for orientation.
_PREVIEW_HEAD = 40
_PREVIEW_TAIL = 80
#: Largest files taken at all.
TEXT_MAX_BYTES = 30 * 1024 * 1024
PDF_MAX_BYTES = 10 * 1024 * 1024
IMAGE_MAX_BYTES = 20 * 1024 * 1024
MAX_PER_MESSAGE = 10
#: One answer of the tool.
_READ_MAX_LINES = 2000
_READ_MAX_CHARS = 60_000
_SEARCH_MAX_HITS = 400

IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"}

TOOL_ATTACHMENT = "attachment_read"

ATTACHMENT_TOOL = {
    "name": TOOL_ATTACHMENT,
    "description": (
        "Read a text file the administrator attached to the conversation and "
        "that was too big to send in the message: a range of its lines, or "
        "only the lines matching a pattern (regular expression, case "
        "insensitive). Lines come numbered."),
    "inputSchema": {
        "type": "object",
        "properties": {
            "name": {"type": "string",
                     "description": "The attachment's name, as given in the message."},
            "start_line": {"type": "integer", "minimum": 1,
                           "description": "First line to read (default 1)."},
            "lines": {"type": "integer", "minimum": 1, "maximum": _READ_MAX_LINES,
                      "description": "How many lines (default 300)."},
            "pattern": {"type": "string",
                        "description": "Only the lines matching this pattern "
                                       f"(at most {_SEARCH_MAX_HITS} hits)."},
        },
        "required": ["name"],
        "additionalProperties": False,
    },
}


class AttachmentError(Exception):
    """A file that cannot be attached; the text says why, in Polish."""


@dataclass
class Attachment:
    name: str
    kind: str                      # "text" | "image" | "pdf"
    size: int = 0                  # bytes of the original
    text: str = ""                 # text: the content, PESEL already masked
    data: str = ""                 # image / pdf: base64
    mime: str = ""
    pasted: bool = False           # a long paste, not a file
    masked: int = 0                # PESEL numbers masked in it
    width: int = 0
    height: int = 0
    path: str = ""                 # the file it came from (to open a PDF)
    lines: int = field(init=False, default=0)

    def __post_init__(self):
        if self.kind == "text":
            self.lines = self.text.count("\n") + (1 if self.text and not self.text.endswith("\n") else 0)

    @property
    def big(self) -> bool:
        """Too big for the message: read with the tool."""
        return self.kind == "text" and len(self.text) > INLINE_MAX_CHARS


def is_long_paste(text: str) -> bool:
    return len(text) >= PASTE_MIN_CHARS or text.count("\n") + 1 >= PASTE_MIN_LINES


def pasted_name(now: datetime | None = None) -> str:
    return f"wklejony_tekst_{(now or datetime.now()).strftime('%H%M%S')}.txt"


def decode_text(raw: bytes) -> str | None:
    """The text of a file, or None for a binary one (Office, zip, exe…).

    UTF-8 (with or without BOM) and UTF-16 with a BOM; otherwise Windows
    1250 — Polish logs and exports from Windows tools."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError:
            return None
    if b"\x00" in raw[:65536]:
        return None
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("cp1250", errors="replace")
    # Control characters other than tab / newlines in quantity: binary.
    sample = text[:65536]
    if sample:
        odd = sum(1 for ch in sample if ord(ch) < 32 and ch not in "\t\n\r\f\v\x1b")
        if odd > len(sample) // 100 + 8:
            return None
    return text.replace("\r\n", "\n")


def from_text(name: str, text: str, mask, *, pasted: bool = False,
              size: int | None = None, path: str = "") -> Attachment:
    """A text attachment; `mask(text) -> (masked, count)` is the PESEL mask."""
    masked, n = mask(text)
    return Attachment(name=name, kind="text", text=masked, pasted=pasted,
                      masked=n, path=path,
                      size=len(text.encode("utf-8")) if size is None else size)


def pdf_attachment(name: str, raw: bytes, path: str = "") -> Attachment:
    if len(raw) > PDF_MAX_BYTES:
        raise AttachmentError(f"„{name}” ma {_size(len(raw))} — PDF może mieć "
                              f"najwyżej {_size(PDF_MAX_BYTES)}.")
    if not raw.startswith(b"%PDF"):
        raise AttachmentError(f"„{name}” nie wygląda na plik PDF.")
    return Attachment(name=name, kind="pdf", size=len(raw), mime="application/pdf",
                      data=base64.b64encode(raw).decode("ascii"), path=path)


def image_attachment(name: str, data_b64: str, mime: str, width: int, height: int,
                     size: int, path: str = "") -> Attachment:
    return Attachment(name=name, kind="image", data=data_b64, mime=mime, size=size,
                      width=width, height=height, path=path)


def from_file(path: str, mask, load_image=None) -> Attachment:
    """A file from disk.  `load_image(path) -> (b64, mime, w, h)` or None
    comes from the panel (Qt scales it like a screenshot)."""
    name = os.path.basename(path) or "plik"
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise AttachmentError(f"Nie można odczytać „{name}” ({exc.strerror or exc}).")
    suffix = os.path.splitext(name)[1].lower()
    if suffix in IMAGE_SUFFIXES:
        if size > IMAGE_MAX_BYTES:
            raise AttachmentError(f"„{name}” ma {_size(size)} — obraz może mieć "
                                  f"najwyżej {_size(IMAGE_MAX_BYTES)}.")
        loaded = load_image(path) if load_image else None
        if not loaded:
            raise AttachmentError(f"Nie udało się wczytać obrazu „{name}”.")
        b64, mime, w, h = loaded
        return image_attachment(name, b64, mime, w, h, size, path)
    limit = PDF_MAX_BYTES if suffix == ".pdf" else TEXT_MAX_BYTES
    if size > limit:
        raise AttachmentError(f"„{name}” ma {_size(size)} — to za dużo "
                              f"(najwyżej {_size(limit)}).")
    try:
        with open(path, "rb") as f:
            raw = f.read(limit + 1)
    except OSError as exc:
        raise AttachmentError(f"Nie można odczytać „{name}” ({exc.strerror or exc}).")
    if suffix == ".pdf" or raw.startswith(b"%PDF"):
        return pdf_attachment(name, raw, path)
    text = decode_text(raw)
    if text is None:
        raise AttachmentError(
            f"„{name}” nie jest plikiem tekstowym, obrazem ani PDF-em. Dokumenty "
            "Office zapisz jako PDF, arkusz jako CSV, archiwum rozpakuj.")
    return from_text(name, text, mask, size=size, path=path)


def unique_name(name: str, taken) -> str:
    if name not in taken:
        return name
    stem, ext = os.path.splitext(name)
    n = 2
    while f"{stem} ({n}){ext}" in taken:
        n += 1
    return f"{stem} ({n}){ext}"


# ══════════════════════════════════════════════════════════════════════════
# What Claude gets
# ══════════════════════════════════════════════════════════════════════════

def _attr(text: str) -> str:
    return text.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;")


def _text_block(att: Attachment) -> str:
    kind = "tekst wklejony przez administratora" if att.pasted else "plik tekstowy"
    head = (f'<załącznik nazwa="{_attr(att.name)}" rodzaj="{kind}" '
            f'linii="{att.lines}" znaków="{len(att.text)}"')
    if not att.big:
        return f"{head}>\n{att.text}\n</załącznik>"
    rows = att.text.split("\n")
    first = "\n".join(rows[:_PREVIEW_HEAD])
    last = "\n".join(rows[-_PREVIEW_TAIL:])
    return (f'{head} treść="za duża do wiadomości — czytaj ją narzędziem '
            f'{TOOL_ATTACHMENT} (zakres linii albo wyszukiwanie wzorca)">\n'
            f"[pierwsze {_PREVIEW_HEAD} linii]\n{first}\n…\n"
            f"[ostatnie {_PREVIEW_TAIL} linii, od linii "
            f"{max(1, len(rows) - _PREVIEW_TAIL + 1)}]\n{last}\n</załącznik>")


def content_blocks(text: str, attachments: list[Attachment]):
    """The content of the user's message: the plain string when nothing is
    attached (as before), else text / image / document blocks."""
    if not attachments:
        return text
    blocks: list[dict] = [{"type": "text", "text": text}]
    for att in attachments:
        if att.kind == "text":
            blocks.append({"type": "text", "text": _text_block(att)})
        elif att.kind == "image":
            blocks.append({"type": "text", "text": (
                f'<załącznik nazwa="{_attr(att.name)}" rodzaj="obraz" '
                f'rozmiar="{att.width}×{att.height} px"/>')})
            blocks.append({"type": "image", "source": {
                "type": "base64", "media_type": att.mime, "data": att.data}})
        elif att.kind == "pdf":
            blocks.append({"type": "text", "text": (
                f'<załącznik nazwa="{_attr(att.name)}" rodzaj="PDF"/>')})
            blocks.append({"type": "document", "title": att.name, "source": {
                "type": "base64", "media_type": "application/pdf", "data": att.data}})
    return blocks


# ══════════════════════════════════════════════════════════════════════════
# How the panel shows it
# ══════════════════════════════════════════════════════════════════════════

def _size(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.0f} KB".replace(".", ",")
    return f"{n / 1024 / 1024:.1f} MB".replace(".", ",")


def _count(n: int) -> str:
    return f"{n:,}".replace(",", " ")


def describe(entry) -> str:
    """One line for a chip — an Attachment or a saved entry (log_entry)."""
    get = (lambda k, d=None: entry.get(k, d)) if isinstance(entry, dict) \
        else (lambda k, d=None: getattr(entry, k, d))
    kind, name = get("kind"), get("name", "")
    if kind == "text":
        lines, chars = get("lines", 0) or 0, get("chars")
        if chars is None:
            chars = len(get("text", "") or "")
        if get("pasted"):
            return f"Wklejony tekst · {_count(lines)} linii, {_count(chars)} znaków"
        return f"{name} · {_count(lines)} linii, {_size(get('size', 0) or 0)}"
    if kind == "image":
        w, h = get("width", 0), get("height", 0)
        return f"{name} · obraz" + (f" {w}×{h}" if w and h else "")
    if kind == "pdf":
        return f"{name} · PDF, {_size(get('size', 0) or 0)}"
    return name


def log_entry(att: Attachment) -> dict:
    """What a saved thread keeps of an attachment: its description, not the
    content (that stays in Claude's record of the conversation)."""
    entry = {"name": att.name, "kind": att.kind, "size": att.size,
             "pasted": att.pasted}
    if att.kind == "text":
        entry.update(lines=att.lines, chars=len(att.text))
    if att.kind == "image":
        entry.update(width=att.width, height=att.height)
    return entry


# ══════════════════════════════════════════════════════════════════════════
# The read tool — big text files, in parts
# ══════════════════════════════════════════════════════════════════════════

class AttachmentShelf:
    """Big text attachments of one conversation, for the tool's thread."""

    def __init__(self):
        self._lock = threading.Lock()
        self._items: dict[str, str] = {}

    def put(self, att: Attachment) -> None:
        if att.kind == "text":
            with self._lock:
                self._items[att.name] = att.text

    def names(self) -> list[str]:
        with self._lock:
            return list(self._items)

    def read(self, arguments: dict) -> tuple[str, bool]:
        name = str(arguments.get("name") or "")
        with self._lock:
            text = self._items.get(name)
            known = list(self._items)
        if text is None:
            if known:
                return ("Nie ma załącznika o tej nazwie. Dostępne: "
                        + ", ".join(f"„{n}”" for n in known), True)
            return ("Ten załącznik nie jest już dostępny (np. wątek wznowiono po "
                    "ponownym uruchomieniu HospitalHub). Poproś administratora, "
                    "żeby dołączył plik jeszcze raz.", True)
        return read_part(text, arguments), False


def read_part(text: str, arguments: dict) -> str:
    rows = text.split("\n")
    total = len(rows)
    pattern = str(arguments.get("pattern") or "")
    if pattern:
        try:
            rx = re.compile(pattern, re.I)
            match = rx.search
        except re.error:
            low = pattern.lower()
            match = lambda line: low in line.lower()  # noqa: E731
        hits, used, more = [], 0, 0
        for i, line in enumerate(rows, 1):
            if match(line):
                if len(hits) >= _SEARCH_MAX_HITS or used > _READ_MAX_CHARS:
                    more += 1
                    continue
                row = f"{i}: {line}"
                hits.append(row)
                used += len(row) + 1
        if not hits:
            return f"Brak linii pasujących do „{pattern}” (plik ma {total} linii)."
        tail = f"\n… i jeszcze {more} pasujących linii — zawęź wzorzec." if more else ""
        return (f"Linie pasujące do „{pattern}” ({len(hits) + more} z {total}):\n"
                + "\n".join(hits) + tail)
    try:
        start = max(1, int(arguments.get("start_line") or 1))
    except (TypeError, ValueError):
        start = 1
    try:
        count = int(arguments.get("lines") or 300)
    except (TypeError, ValueError):
        count = 300
    count = max(1, min(count, _READ_MAX_LINES))
    if start > total:
        return f"Plik ma tylko {total} linii."
    out, used = [], 0
    end = min(total, start + count - 1)
    for i in range(start, end + 1):
        row = f"{i}: {rows[i - 1]}"
        if used + len(row) > _READ_MAX_CHARS and out:
            end = i - 1
            break
        out.append(row)
        used += len(row) + 1
    note = (f"\n[dalej: start_line={end + 1}; plik ma {total} linii]"
            if end < total else f"\n[koniec pliku, {total} linii]")
    return f"Linie {start}–{end} z {total}:\n" + "\n".join(out) + note

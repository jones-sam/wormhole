#!/usr/bin/env python3
"""wh: send and receive files and folders through wormhole.app, end-to-end encrypted.

send:     wh <folder-or-file>... [-n NAME] [-z] [-a] [-p] [-e 1|2|6|12|24]
             [-l 1|5|10|20|50|100] [-m NOTE] [-x PATTERN]... [--gitignore] [-c | -u]
             [--qr] [--split] [-v]
          <command> | wh - [-n NAME] [...]
receive:  wh            (then paste the link)
          wh '<link>' [-d FOLDER] [--raw] [-v]
          wh <code>       (the end of the link, as shown when sending)
          wh '<link>' -o - | <command>
          wh --info '<link>'  (only shows what is behind it)
after:    wh --list       (numbered, with the whole link)
          wh --delete N|'<link>'...
          wh --change N|'<link>' [-e 1|2|6|12|24] [-l 1|5|10|20|50|100]
needs:    python-cryptography (pacman -S python-cryptography, or pip install cryptography),
          gpg (only for password-protected files); on Linux also tar, wl-clipboard or xclip

Sending tars folders (a single file goes as is), uploads and prints the share link. -c copies
the command for the recipient to the clipboard, and -u the link. -z makes a zip instead of a
tar, and -a sends the files as they are, without packing them into anything. With -p the tar or zip is also encrypted with a password
(gpg, AES-256), so the link alone is not enough to open it.

With - whatever is piped in is sent as one file, called NAME. -p encrypts that as well. With -o -
a file that is received goes to stdout instead, without being unpacked.

The link works as soon as the upload starts: whoever opens it waits until it is complete.

Receiving saves into the current folder, or the one given with -d. Tars and zips are unpacked
and gpg files decrypted, asking for the password, whether or not they were made with this
script. Nothing is overwritten. If it breaks off, the same command continues from there.

Wormhole stores at most 5.5 GB per link. Anything bigger is split, after asking, into
several uploads plus a small index that lists them; the link to the index is the one to
share. The index is plain text, so the parts can also be joined by hand.

How it works (same protocol as the wormhole.app web client):
  1. random 16-byte master key -> stays in the URL fragment, never sent
  2. each file encrypted as RFC 8188 aes128gcm (64 KiB records, HKDF-SHA256 keys)
  3. room created at /api/room with an HKDF-derived reader token
  4. an encrypted torrent descriptor (names, piece hashes) is attached to the room
  5. encrypted pieces go straight to Backblaze B2 with per-piece upload tokens
Receiving derives the reader token from the link, then does the same in reverse.
"""
import argparse
import base64
import codecs
import collections
import colorsys
import contextlib
import errno
import fnmatch
import functools
import getpass
import glob
import gzip
import hashlib
import http.client
import json
import math
import mimetypes
import os
import queue
import re
import secrets
import shlex
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import threading
import time
import unicodedata
import urllib.error
import urllib.request
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor, wait

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

API = os.environ.get("WH_API", "https://wormhole.app/api")
SITE = "https://wormhole.app"
BUCKET = "socket-dev-prod"  # the B2 bucket the website uses
UA = "Wormhole-Client/1.0"
EXPIRE = {hours: hours * 3600 for hours in (1, 2, 6, 12, 24)}  # the only ones Wormhole takes
LIMITS = {1, 5, 10, 20, 50, 100}

RS = 64 * 1024          # ECE record size
TAG = 16                # GCM tag
REC_DATA = RS - TAG - 1 # plaintext bytes per record (1 byte delimiter)
HEADER_LEN = 16 + 4 + 1 # salt + rs + idlen
PARALLEL = 4
BLOCK = 65536  # bytes moved between reports of progress
MAX_CLOUD = int(os.environ.get("WH_MAX_SIZE", 5.5e9))  # most the server stores per link
PART = MAX_CLOUD * 10 // 11  # 5 GB, leaves room for the encryption overhead
SITE_MAX = 10e9              # the website's own limit, above MAX_CLOUD it is peer-to-peer
REPO = "https://github.com/jones-sam/wormhole"
WINDOWS = os.name == "nt"
MAC = sys.platform == "darwin"
# other systems have a different tar or none, so there Python does it
GNU_TAR = sys.platform.startswith("linux") and not os.environ.get("WH_PYTHON_TAR")
NOTE_MAX = 500  # characters
PGP_MESSAGE = "-----BEGIN PGP MESSAGE-----"
INDEX_MAGIC = "wh split file, version 1"

LINK = re.compile(r"(?:https?://)?(?:www\.)?wormhole\.app/([\w-]+)/?(?:#([\w-]*)=*)?", re.ASCII)
ROOM = re.compile(r"[\w-]+", re.ASCII)
# the same without the address, as in "wh <room>.<key>"
CODE = re.compile(r"([\w-]+)[.#]([\w-]{22})", re.ASCII)
TAR_NAME = re.compile(r"\.(tar(\.\w+)?|tgz|tbz2?|txz|tzst)$", re.IGNORECASE)
# names that mean a device on Windows, whatever the extension
RESERVED = re.compile(r"con|prn|aux|nul|conin\$|conout\$|(com|lpt)[0-9¹²³]", re.IGNORECASE)
GPG_NAME = re.compile(r"\.(gpg|pgp|asc)$", re.IGNORECASE)


# ---------- output: everything for people goes to stderr, only results to stdout ----------

def is_terminal():
    """Whether stderr is a terminal that understands escape codes."""
    if not sys.stderr.isatty() or os.environ.get("TERM") == "dumb":
        return False
    if WINDOWS:  # older consoles need them switched on
        import ctypes
        from ctypes import wintypes
        kernel32, mode = ctypes.windll.kernel32, wintypes.DWORD()
        kernel32.GetStdHandle.restype = wintypes.HANDLE
        handle = wintypes.HANDLE(kernel32.GetStdHandle(-12))
        return bool(kernel32.GetConsoleMode(handle, ctypes.byref(mode))
                    and kernel32.SetConsoleMode(handle, mode.value | 4))
    return True


VERBOSE = False
EXCLUDE = []       # the patterns given with -x
GITIGNORE = False  # whether to leave out what git ignores
ANIMATE = not os.environ.get("WH_NO_ANIMATION")
OUTPUT = threading.RLock()  # held while writing, because bars are drawn from a thread
TERMINAL = is_terminal()
COLOR = TERMINAL and not os.environ.get("NO_COLOR")
BOLD, DIM, RED, GREEN, YELLOW, CYAN = "1", "2", "31", "32", "33", "36"


def style(text, *codes):
    return f"\033[{';'.join(codes)}m{text}\033[0m" if COLOR and text else str(text)


def log(*a):
    with OUTPUT:
        if Screen.active:
            Screen.active.log(" ".join(map(str, a)))
            return
        try:
            print(*a, file=sys.stderr, flush=True)
        except OSError:
            pass  # the terminal was closed, cleaning up still has to go on


def step(text):
    log(style("•", CYAN), text)


def done(text):
    log(style("✓", GREEN, BOLD), text)


def warn(text):
    log(style("!", YELLOW, BOLD), text)


def detail(text):
    """Only shown with --verbose."""
    if VERBOSE:
        log(style(f"  {text}", DIM))


def shown_path(name):
    """A path, made safe to print: what isn't printable becomes ?."""
    return "".join(c if c.isprintable() else "?" for c in name)


def detail_path(name):
    """Name a file being packed or unpacked, like tar -v does."""
    if VERBOSE:
        detail("/".join(safe_part(os.fsencode(p)) for p in name.rstrip("/").split("/")))


def human(n):
    return (f"{n / 1e9:.1f} GB" if n >= 1e9 else f"{n / 1e6:.1f} MB" if n >= 1e5
            else f"{n / 1e3:.1f} KB" if n >= 1e3 else plural(n, "byte"))


def plural(n, word):
    return f"{n:,} {word}" + ("" if n == 1 else "s")


def expiry(when):
    """For example "in 24 hours (Thu 15:08)"."""
    minutes = max(0, round((when - time.time()) / 60))
    span = plural(round(minutes / 60), "hour") if minutes >= 60 else plural(minutes, "minute")
    return f"in {span} ({time.strftime('%a %H:%M', time.localtime(when))})"


def columns():
    try:
        return os.get_terminal_size(sys.stderr.fileno()).columns or 80
    except (OSError, ValueError):
        return 80


def cells(text):
    """How many columns text takes up in a terminal."""
    total = last = 0
    for c in text:
        if c == "\ufe0f":  # shows the character before it as an emoji, which is wide
            width = 1 if last == 1 else 0
        elif unicodedata.category(c) in ("Mn", "Me", "Cf") or last == 2 and "🏻" <= c <= "🏿":
            width = 0  # drawn onto the character before it, like an accent or skin tone
        elif "\u1160" <= c <= "\u11ff":
            width = 0  # the rest of a Korean syllable, which macOS takes apart in file names
        else:
            width = last = 2 if unicodedata.east_asian_width(c) in "WF" else 1
        total += width
    return total


def shorten(text, width):
    if cells(text) <= width:
        return text
    while text and cells(text) >= width:
        text = text[:-1]
    return text + "…"


def box(title, rows, link=None, color=CYAN, command=None):
    """A frame with (label, value) rows, and the link standing out at the top, with the
    command that does the same below it."""
    room = columns() - 6
    pad = max((len(label) for label, _ in rows), default=0) + 2
    lines = [(link, style(link, BOLD, color)), ("", "")] if link else []
    if command:  # never shortened, it has to be copied whole
        lines[1:1] = [(f"or run:  {command}", style("or run:  ", DIM) + style(command, BOLD))]
    for label, value in rows:
        value = shorten(value, max(room - pad, 10))
        lines.append((f"{label:{pad}}{value}", style(f"{label:{pad}}", DIM) + value))
    title = shorten(title, max(room - 2, 10))
    width = max([cells(plain) for plain, _ in lines] + [cells(title) + 2])
    edge = "│" if width <= room else ""  # too narrow: no sides, so the link stays in one piece
    width = min(width, max(room, 0))

    def line(plain="", shown=""):
        fill = " " * (width - cells(plain))
        return f"{style(edge, color)}  {shown}{fill}  {style(edge, color)}" if edge else shown

    top = f"╭─ {title} " + "─" * (width + 1 - cells(title)) + "╮"
    log()
    log(style("╭─ ", color) + style(title, BOLD) + style(top[len(title) + 3:], color))
    for plain, shown in [("", ""), *lines, ("", "")]:
        log(line(plain, shown))
    log(style("╰" + "─" * (width + 4) + "╯", color))
    log()


class Piece:
    """Follows one piece of a transfer for the animation, as the progress of request()."""

    def __init__(self, bar, size):
        self.bar, self.size, self.moved, self.share = bar, max(size, 1), 0, 0

    def __call__(self, n):
        """n more bytes have moved, or with 0 a new attempt begins."""
        # without OUTPUT, so a transfer isn't held up by a slow terminal. Threads may overwrite
        # each other's count for the bar, but that is only used for the speed of the animation
        self.moved = self.moved + n if n else 0
        self.bar.moved += n
        self.share = max(self.share, min(self.moved / self.size, 1))


class Flight:
    """A file flying through the animation."""

    def __init__(self, mark, angle, share=0, boxed=False):
        self.mark, self.angle = mark, angle
        self.share = share  # how much of the way it has come
        self.boxed = boxed  # on its way into the box or out of it, instead of in the tunnel
        # how far it is from the box in the middle to its place in the tunnel, and whether it is
        # going there (1), back (-1) or neither (0)
        self.apart, self.parting = 1, 0


# the characters that stand for kinds of files in the animation
TEXT_MARK, ARCHIVE_MARK, LOCK_MARK = "≡", "#", "🔒"  # the last is two columns wide
MARKS = {ext: mark for mark, exts in {
    ARCHIVE_MARK: "zip 7z rar tar gz tgz bz2 tbz2 xz txz zst tzst jar",
    "λ": "py pyi ipynb js mjs cjs jsx ts tsx vue svelte html htm css scss sass less c h cc cpp hpp "
         "cs go rs java kt kts scala swift m rb php pl lua r jl hs ml ex exs erl clj dart zig nim "
         "asm s sh bash zsh fish bat cmd ps1 sql json jsonc yaml yml toml xml cmake gradle",
    "▦": "csv tsv xls xlsx xlsm ods numbers parquet db sqlite sqlite3",
    "A": "ttf otf ttc woff woff2",
    "◉": "iso img dmg exe msi deb rpm apk appimage pkg bin so dll",
}.items() for ext in exts.split()}


def file_mark(name, unlocked=False):
    """The mark for a file. unlocked is for when the password is known already: a lock means
    that it still has to be entered."""
    name = re.sub(r"\.part\d+$", "", name).lower()
    if unlocked:
        name = GPG_NAME.sub("", name)
    elif GPG_NAME.search(name):
        return LOCK_MARK
    mark = MARKS.get(name.rpartition(".")[2])
    if mark:
        return mark
    kind = mimetypes.guess_type(name)[0] or ""
    return {"image": "▲", "audio": "♪", "video": "►"}.get(kind.split("/")[0], TEXT_MARK)


def varied(marks):
    """The marks to show if there are too many: one of each kind first, then the second of
    each, and so on."""
    seen, order = collections.Counter(), []
    for mark in marks:
        order.append((seen[mark], mark))
        seen[mark] += 1
    order.sort(key=lambda item: item[0])
    return [mark for _, mark in order[:Wormhole.KINDS]]


def name_marks(names):
    """The marks for what is in an archive. Folders end with a slash, and don't count."""
    names = [name for name in names if not name.endswith("/")]
    return varied(map(file_mark, names[::len(names) // 2000 + 1]))  # enough to go by


def contents(sources):
    """The names of the files in sources."""
    for src in sources:
        if os.path.isdir(src):
            for _, _, files in tree(src):
                yield from files
        else:
            yield os.path.basename(src)


def piece_marks(files, plen):
    """For each piece of plen bytes, the marks of files in it that can be shown. files is a
    list of (mark, size), in the order in which they are transferred."""
    marks, pos = [[] for _ in range(math.ceil(sum(n for _, n in files) / plen))], 0
    for mark, n in files:
        for i in range(pos // plen, (pos + n - 1) // plen + 1):
            marks[i].append(mark)
        pos += n
    return [varied(found) for found in marks]


def shape(mark, size):
    """The lines that draw a file, from size 0, far away, to 3, the box in the middle."""
    if size == 0:
        return ("▪",)
    line = "─" * cells(mark)
    return ((f"[{mark}]",), (f"┌{line}┐", f"│{mark}│", f"└{line}┘"),
            (f"┌─{line}─┐", f"│ {mark} │", f"└─{line}─┘"))[size - 1]


class Wormhole:
    """The animation: a tunnel of rings that spiral into the middle when sending, and out of it
    when receiving, changing colour as they go. During a transfer the files fly along, it turns
    faster or slower when the speed is above or below average, and near the end it glows.
    Packing and unpacking are a scene without the tunnel: files go into a box in the middle, or
    come out of it. For the transfer, the box splits up into the files that fly along."""
    SHADES = " .:-=+*#%@"
    TRIP = 2.6   # seconds a file takes at the normal speed
    FILES = 5    # how many are on their way at once
    KINDS = 8    # how many files of a piece can be shown
    PART = 0.6   # seconds the box takes to split up, or to be put together again
    OWED = 6     # how many files are shown being packed or unpacked, even if it was quicker
    RECENT = 1.5  # seconds over which the current speed is measured
    AURA = 0.6   # the share of a transfer after which the glow around it begins
    COLLAPSE, FLASH = 0.45, 0.12  # seconds the ending takes

    def __init__(self, height, outward=False):
        self.height, self.width, self.outward = height, self.width_for(height), outward
        self.phase, self.pace = 0, 1  # how far it has turned, and how fast it does
        self.aura = self.target = 0  # how strong the glow around it is, and is becoming
        # the transfer, how long it has taken, and its bytes: all, and mostly the latest ones
        self.bar, self.took, self.moved, self.recent = None, 0, 0, 0
        # the files on their way, the marks of the next ones, how many there have been, and how
        # long ago the last one set off, as a share of a trip
        self.flights, self.marks = [], collections.deque(maxlen=2 * self.KINDS)
        self.count, self.launched = 0, 1
        # the mark of the box in the middle, if any, the one it gets when all files are in, and
        # the last one, which is still there while the box shrinks
        self.box = self.sealed = self.symbol = None
        self.size = 0  # of the box, up to 1
        self.items = collections.deque(maxlen=2 * self.KINDS)  # marks of what goes in or out
        self.busy = False  # whether the box is being worked on
        self.owed = 0  # how many files still have to go into it or come out
        self.leaving = False  # whether the box will split up, as soon as all is in
        self.shaken = 0  # seconds it still shakes, because the password was wrong
        self.rested = self.late = 0  # seconds since all is in, and since it should have left
        self.open = 0  # how far the tunnel has opened
        self.waiting, self.calm = False, 0  # for the sender, and how much it shows
        self.ending = None  # seconds since the ending began
        self.grey = False
        self.cells = []  # for each row, (distance from the middle, angle) of every cell
        for y in range(height):
            row = []
            for x in range(self.width):
                dx, dy = (x + 0.5 - self.width / 2) / (2 * height), (y + 0.5) / height * 2 - 1
                row.append((math.hypot(dx, dy), math.atan2(dy, dx)))
            self.cells.append(row)

    @staticmethod
    def width_for(height):
        return 4 * height + 16  # the tunnel looks round, with room for files at the sides

    def clear(self):
        self.flights, self.target = [], 0
        self.unbox()

    def unbox(self):
        """Make the box go away, with the files that still had to go into it or come out."""
        self.box = self.sealed = None
        self.owed, self.leaving = 0, False
        self.items.clear()
        self.flights = [flight for flight in self.flights if not flight.boxed]

    def gather(self, box):
        """Put what is in the tunnel together into a box in the middle. Without box, only take
        away the one there is."""
        self.unbox()
        self.box, self.rested = box, 0
        if box:
            for flight in self.flights:
                flight.parting = -1

    def split(self):
        """Let the box split up into files, spread out as if they had been flying for a while."""
        mark = self.sealed or self.box
        self.unbox()
        for i in reversed(range(self.FILES)):
            flight = Flight(mark, self.count * 2.4, i / self.FILES)
            flight.apart, flight.parting = 0, 1
            self.flights.append(flight)
            self.count += 1
        self.launched = 0

    def settled(self):
        """Whether the files that went into the box or came out of it have been shown."""
        return not self.owed and not self.leaving and all(
            flight.share > 0.6 if flight.boxed else not flight.parting for flight in self.flights)

    def advance(self, dt, bar):
        """Move everything on by dt seconds. bar is the transfer going on, if any."""
        dt = min(dt, 0.5)  # it may have been stopped with Ctrl-Z
        if bar is not self.bar:
            self.bar, self.took, self.moved, self.recent = bar, 0, 0, 0
            self.launched = 1
        pace = 1
        if bar:
            moved = bar.moved
            self.took += dt
            self.recent = self.recent * math.exp(-dt / self.RECENT) + moved - self.moved
            self.moved = moved
            share = bar.share()
            # when all has been sent, it only waits for the server to confirm that
            pace = self.compare() if share < 1 else 1
            self.target = max(0, (share - self.AURA) / (1 - self.AURA))
        elif self.waiting:
            pace = 0.3
        elif self.box:
            self.target = 0
        # without a transfer the glow stays, as there may be things left to do after it
        ease = 1 - math.exp(-dt / 0.4)
        self.pace += (pace - self.pace) * ease
        self.aura += (self.target - self.aura) * ease
        self.phase += 5 * self.pace * dt
        self.shaken = max(0, self.shaken - dt)
        self.calm += (self.waiting - self.calm) * ease
        self.size += (bool(self.box) - self.size) * ease
        self.open += ((not self.box) - self.open) * (1 - math.exp(-dt / 0.25))
        self.symbol = self.box or self.symbol
        if self.box:
            self.pack(dt)
        # around the box they are quicker, and closer together
        step = 1.6 * dt / self.TRIP if self.box else self.pace * dt / self.TRIP
        gap = 1 / (8 if self.box else self.FILES)
        for flight in self.flights:
            if flight.parting:
                flight.apart += flight.parting * dt / self.PART
                if flight.apart >= 1:
                    flight.parting = 0
            else:
                flight.share += step
        self.flights = [f for f in self.flights if f.share < 1 and (f.parting >= 0 or f.apart > 0)]
        if any(flight.parting > 0 for flight in self.flights):
            return
        self.launched += step
        marks = self.items if self.box else self.marks
        if marks and self.launched >= gap and (self.busy or self.owed if self.box else bar):
            mark = marks.popleft()
            marks.append(mark)  # again later, unless newer ones push it out
            self.flights.append(Flight(mark, self.count * 2.4, boxed=bool(self.box)))
            self.count += 1
            # what is left over counts for the next one, so they stay evenly spaced
            self.launched = 0 if self.launched >= 1 else self.launched - gap
            self.owed = max(0, self.owed - 1)

    def pack(self, dt):
        """Lock the box when all files are in, and split it up after that if it has to leave. When
        receiving, it only was about the password, so then it just goes away."""
        self.late = self.late + dt if self.leaving else 0
        if self.owed or self.flights:
            self.rested = 0
        else:
            self.rested += dt
            if self.sealed and self.rested > 0.15:
                self.box, self.sealed, self.rested = self.sealed, None, 0
        if self.leaving and (self.rested > 0.3 and not self.sealed or self.late > 2):
            if self.outward:
                self.unbox()
            else:
                self.split()

    def compare(self):
        """How fast data has been moving lately compared to the average of this transfer: 1 is
        the same, and 0 that it has stalled."""
        if not self.moved:
            return 1 if self.took < 3 else 0  # it takes a moment to begin
        lately = self.recent / (self.RECENT * (1 - math.exp(-self.took / self.RECENT)) or 1)
        pace = lately * self.took / self.moved
        return 0 if pace < 0.05 else min(pace, 2.5)

    def palette(self, t):
        """The escape code for each shade at t seconds."""
        codes = []
        for level in range(len(self.SHADES)):
            depth = level / (len(self.SHADES) - 1)
            pulse = 0.85 + 0.15 * math.sin(2.5 * t)
            rgb = colorsys.hsv_to_rgb((0.72 + t / 12 + 0.18 * depth) % 1,
                                      0 if self.grey else 0.9 - 0.45 * depth,
                                      (0.35 + 0.65 * depth) * pulse)
            if os.environ.get("COLORTERM") in ("truecolor", "24bit"):
                codes.append("38;2;{};{};{}".format(*(round(c * 255) for c in rgb)))
            else:
                r, g, b = (round(c * 5) for c in rgb)
                codes.append(f"38;5;{16 + 36 * r + 6 * g + b}")
        return codes

    def files(self, t):
        """(row, column, character) of the files in flight, and of the box in the middle."""
        def place(lines, x, y):
            for i, line in enumerate(lines):
                # nothing comes after a lock, because it covers the next column too
                chars = [c for char in line for c in ([char, ""] if char == LOCK_MARK else [char])]
                for j, char in enumerate(chars):
                    yield int(y) + i - len(lines) // 2, int(x) + j - len(chars) // 2, char

        middle = self.width / 2, self.height / 2
        for flight in self.flights:
            near = 1 - flight.share if self.outward else flight.share  # 1 is in the middle
            dist = 1.35 * (1 - near ** 2)
            angle = flight.angle
            if not flight.boxed:
                angle -= 2.5 * near ** 2  # turning the same way as the tunnel
            apart = min(max(flight.apart, 0), 1)
            dist *= apart * (2 - apart)  # slowing down towards its place
            size = 2 if flight.boxed else (dist > 0.35) + (dist > 0.7)
            if dist > 0.12:
                yield from place(shape(flight.mark, size),
                                 middle[0] + dist * math.cos(angle) * 2 * self.height,
                                 middle[1] + dist * math.sin(angle) * self.height / 2)
        size = self.size * self.shrunk()  # drawn last, so files disappear under it
        if self.symbol and size > 0.1:
            shake = 0
            if self.shaken or self.box == LOCK_MARK and self.busy and t % 1.2 < 0.4:
                shake = 1 if t % 0.2 < 0.1 else -1
            yield from place(shape(self.symbol, (size > 0.3) + (size > 0.55) + (size > 0.8)),
                             middle[0] + shake, middle[1])

    def shrunk(self):
        """The size everything has left during the ending."""
        return 1 if self.ending is None else max(0, 1 - self.ending / self.COLLAPSE)

    def level(self, dist, angle):
        """Which shade a cell of the tunnel has."""
        if not 0.13 < dist < 1:
            return 0
        # the log packs the rings closer towards the middle
        wave = math.sin(7 * math.log(dist) + 2 * angle - (1 if self.outward else -1) * self.phase)
        return round((wave + 1) / 2 * min(1, (1 - dist) * 5) * (len(self.SHADES) - 1))

    def halo(self, dist, t):
        """Which shade the glow around the tunnel has."""
        if dist < 0.85:
            return 0
        strength = self.aura * (0.85 + 0.15 * math.sin(4 * t))
        return round(5 * strength * max(0, 1 - abs(dist - 1) / 0.4))

    def frame(self, t):
        """The rows, with the colours at t seconds."""
        # it makes some room for the glow, as there is none above and below
        reach = 1 - 0.2 * self.aura
        reach *= 1 - self.calm * (0.15 + 0.12 * math.sin(1.6 * t))  # like breathing
        reach *= self.open * self.shrunk()
        palette = self.palette(t)
        # the glow uses thin characters in the brightest colour
        bright, top = palette[-1], len(self.SHADES) - 1
        flying = {(y, x): c for y, x, c in self.files(t)}
        for (y, x), char in flying.items():  # half a lock would move the rest of the row
            if char == LOCK_MARK and (flying.get((y, x + 1)) != "" or x + 1 >= self.width) \
                    or char == "" and (flying.get((y, x - 1)) != LOCK_MARK or x < 1):
                flying[y, x] = " "
        rows = []
        for y, cells_ in enumerate(self.cells):
            row, last = "", None
            for x, (dist, angle) in enumerate(cells_):
                char, code = flying.get((y, x)), "1;97"
                if char is not None:
                    pass
                elif self.shrunk() and reach < 0.05:  # no tunnel
                    char = " "
                elif self.shrunk():
                    level, halo = self.level(dist / reach, angle), self.halo(dist / reach, t)
                    char, code = self.SHADES[max(level, halo)], palette[level]
                    if halo > level:
                        code = bright
                else:  # it has collapsed, and flashes in the middle
                    char = self.SHADES[round(max(0, 1 - dist / 0.4) * top)]
                if COLOR and char.strip() and code != last:
                    row += f"\033[0;{code}m"
                    last = code
                row += char
            rows.append(row.rstrip() + ("\033[0m" if last else ""))
        return rows


class Screen:
    """The part of the terminal being drawn: the animation at the top, below it everything
    logged since it started, and the progress bar as the last line. Only one is active, and
    only on a terminal."""
    active = None
    transferred = False  # whether a transfer was completed, for the ending

    def __init__(self, outward=False):
        self.outward, self.lines, self.bar, self.wormhole = outward, [], None, None
        self.keys, self.stop, self.began = Keys(), threading.Event(), time.monotonic()
        self.drawn = self.began  # when the animation was last moved on
        self.ending = None  # when the ending began
        self.asking = None  # the question on the last line, with what has been typed
        self.shown, self.last = [], ""  # the animation and last line as they were last drawn
        self.squeezed = False  # whether the window has been too small since the last drawing
        self.front = self.foreground()  # False if what is on the screen isn't ours any more

    @classmethod
    def start(cls, outward=False, room=25):
        """room is how many lines will probably follow below the animation."""
        if not TERMINAL or cls.active:
            return
        self = cls(outward)
        self.keys.start()
        with OUTPUT:
            if ANIMATE and not VERBOSE:  # then other programs write to the terminal too
                size = self.size()
                for height in (11, 7):
                    if size.lines >= height + room or height == 7 and size.lines >= 16:
                        if size.columns > Wormhole.width_for(height):
                            self.wormhole = Wormhole(height, outward)
                        break
            if self.front:
                self.repaint()
            cls.active = self
        cls.handle_signals({"SIGTSTP": self.suspend, "SIGCONT": self.resumed,
                            "SIGWINCH": self.resized})
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    @classmethod
    def stage(cls, box, marks=(), more=False):
        """Show files with these marks going into a box in the middle, or coming out of it. With
        more, they are added to those from before. box is the mark on the box itself."""
        with OUTPUT:
            if cls.active and cls.active.wormhole:
                wormhole = cls.active.wormhole
                if not more or not wormhole.box:
                    wormhole.gather(box)
                wormhole.items.extend(marks)
                wormhole.owed = min(wormhole.owed + len(marks), wormhole.OWED)

    @classmethod
    def shake(cls):
        """Shake the box, for a wrong password."""
        with OUTPUT:
            if cls.active and cls.active.wormhole:
                cls.active.wormhole.shaken = 0.5

    @classmethod
    def seal(cls, box):
        """Change the mark on the box, once all files are in."""
        with OUTPUT:
            if cls.active and cls.active.wormhole:
                cls.active.wormhole.sealed = box

    def settled(self):
        """Whether the last files have come out of the box, or can't be shown any more."""
        with OUTPUT:
            return not (self.wormhole and self.front) or self.wormhole.settled()

    @classmethod
    def finish(cls):
        """After a successful transfer: let the tunnel collapse, and leave the still picture."""
        self = cls.active
        if not self or not cls.transferred:
            return
        # Ctrl-C only skips this, as everything has been done
        with contextlib.suppress(KeyboardInterrupt):
            limit = time.monotonic() + 2
            while not self.settled() and time.monotonic() < limit:
                time.sleep(0.05)
            with OUTPUT:
                if not self.wormhole or not self.front or not self.foreground():
                    return
                self.wormhole.flights = []
                self.ending = time.monotonic()
            time.sleep(Wormhole.COLLAPSE + Wormhole.FLASH)

    @classmethod
    def close(cls, erase=False, failed=False):
        """Stop drawing. The animation stays as a still picture, unless it has to be erased. It
        is grey if wh failed."""
        self = cls.active
        if not self:
            return
        cls.handle_signals(dict.fromkeys(("SIGTSTP", "SIGCONT", "SIGWINCH"), signal.SIG_DFL))
        self.stop.set()
        self.keys.close()
        self.thread.join(1)
        with OUTPUT:
            if erase and self.front:
                self.erase()
            elif self.wormhole:
                self.wormhole.clear()  # without files halfway
                self.wormhole.size, self.wormhole.calm, self.wormhole.open = 0, 0, 1
                self.wormhole.waiting = False
                self.wormhole.aura, self.wormhole.grey, self.ending = 0, failed, None
                self.draw()
            self.write("\033[?25h")
            cls.active = None

    @staticmethod
    def handle_signals(handlers):
        for name, handler in handlers.items():
            # not on Windows, and left alone if whoever started wh wants it ignored
            if hasattr(signal, name) and signal.getsignal(getattr(signal, name)) != signal.SIG_IGN:
                signal.signal(getattr(signal, name), handler)

    @staticmethod
    def foreground():
        """Whether the terminal is wh's to draw on, instead of the shell's after "wh file &"."""
        try:
            return WINDOWS or os.tcgetpgrp(sys.stderr.fileno()) == os.getpgrp()
        except (OSError, ValueError):
            return True  # not the terminal wh was started from, so without a shell

    def suspend(self, *_):
        """Ctrl-Z: leave the terminal as the shell expects it, and then stop."""
        with OUTPUT:
            if self.front:
                self.clear_last()
                self.write("\033[?25h")
            self.keys.ordinary()
            signal.signal(signal.SIGTSTP, signal.SIG_DFL)
            signal.raise_signal(signal.SIGTSTP)
            signal.signal(signal.SIGTSTP, self.suspend)  # from here on it has been continued
            self.front = False

    def resumed(self, *_):
        self.front = False

    def resized(self, *_):
        # it may have been made larger again by the next drawing, but by then the top of the
        # animation has scrolled off
        if self.wormhole and not self.fits(self.lines):
            self.squeezed = True

    def repaint(self):
        """Draw everything again below whatever else is on the screen by now."""
        if self.wormhole and not self.fits(self.lines):
            self.wormhole = None
        if self.wormhole:
            self.shown = self.picture()
            self.write("\033[?25l" + "".join(f"{row}\n" for row in self.shown + self.lines))
        self.front, self.squeezed, self.last = True, False, ""

    @classmethod
    @contextlib.contextmanager
    def paused(cls):
        """While another program needs the keyboard and an ordinary terminal."""
        self = cls.active
        cls.close(erase=True)
        try:
            yield
        finally:
            if self:
                cls.start(self.outward)

    @classmethod
    def prompt(cls, question, hidden=False):
        """Ask for a line of text below the animation, which goes on meanwhile. Like input()
        and getpass(), this can raise EOFError and KeyboardInterrupt."""
        self = cls.active
        if not self or not self.keys.thread:
            with cls.paused():
                if hidden:
                    return getpass.getpass(question)
                # on stderr, so stdout only ever has results
                print(question, end="", file=sys.stderr, flush=True)
                return input()
        typed, self.keys.typed = "", queue.SimpleQueue()
        try:
            while True:
                with OUTPUT:
                    self.asking = question + ("" if hidden else typed)
                    self.draw()
                try:
                    char = self.keys.typed.get(timeout=0.2)  # so Ctrl-C also works on Windows
                except queue.Empty:
                    if not self.keys.thread.is_alive():
                        raise EOFError
                    continue
                if char in ("\r", "\n"):
                    return typed
                if char == "\x03":
                    raise KeyboardInterrupt
                if char is None or char == "\x04" and not typed:  # Ctrl-D
                    raise EOFError
                if char in ("\x7f", "\b"):
                    typed = typed[:-1]
                elif char == "\x15":  # Ctrl-U
                    typed = ""
                elif char >= " ":
                    typed += char
        finally:
            self.keys.typed = None
            with OUTPUT:
                self.asking = None
                self.log(question + ("" if hidden else typed))

    @staticmethod
    def size():
        try:
            return os.get_terminal_size(sys.stderr.fileno())
        except (OSError, ValueError):
            return os.terminal_size((80, 24))

    @staticmethod
    def write(text):
        try:
            sys.stderr.write(text)
            sys.stderr.flush()
        except (OSError, RuntimeError):
            pass  # the terminal was closed, and cleaning up still has to go on. Or it is
            # Ctrl-Z in the middle of another write, which Python doesn't allow

    def height(self, lines):
        """How many rows lines take up, as long ones continue on the next."""
        width = max(self.size().columns, 1)
        return sum(max(1, math.ceil(cells(re.sub(r"\033\[[\d;]*m", "", line)) / width))
                   for line in lines)

    def picture(self):
        now = time.monotonic()
        self.wormhole.busy = bool(self.bar and self.bar.boxed)
        self.wormhole.waiting = bool(self.bar and self.bar.calm)
        self.wormhole.advance(now - self.drawn, self.bar if self.bar and self.bar.files else None)
        self.wormhole.ending = None if self.ending is None else now - self.ending
        self.drawn = now
        return [*self.wormhole.frame(now - self.began), ""]

    def fits(self, lines):
        size = self.size()
        return size.columns > self.wormhole.width \
            and self.wormhole.height + 2 + self.height(lines) < size.lines

    def clear_last(self):
        """Clear the last line. It takes up several rows if the window was made narrower."""
        up = self.height([self.last]) - 1
        self.write((f"\033[{up}A" if up else "") + "\r\033[J")
        self.last = ""

    def erase(self):
        """Take the animation away and move the rest up."""
        self.clear_last()
        if not self.wormhole:
            return
        rows, lines = self.height(self.shown), self.lines
        up = rows + self.height(lines)
        # what has scrolled off the top can't be changed, so it shouldn't be repeated either
        gone = up - (self.size().lines - 1) - rows
        while gone > 0 and lines:
            gone, lines = gone - self.height(lines[:1]), lines[1:]
        self.write(f"\033[{up}A\033[J" + "".join(f"{line}\n" for line in lines))
        self.wormhole = None

    def log(self, text):
        """Add lines between the animation and the bar."""
        lines = text.split("\n")
        if not self.foreground():
            self.lines += lines
            self.front = False
            self.write("".join(f"{line}\n" for line in lines))
            return
        if not self.front:
            self.repaint()
        self.clear_last()
        if self.wormhole and (self.squeezed or not self.fits(self.lines + lines)):
            self.erase()  # what scrolls off the screen can't be redrawn
        self.lines += lines
        self.write("".join(f"{line}\n" for line in lines))
        self.draw()

    def draw(self):
        if not self.foreground():
            self.front = False
            return
        if not self.front:
            self.keys.unbuffered()
            self.repaint()
        if self.wormhole and (self.squeezed or not self.fits(self.lines)):
            self.erase()  # the window was made smaller
        up = self.height([self.last]) - 1
        out = f"\033[{up}A\r\033[J" if up else "\r"
        if self.wormhole:
            below = self.height(self.lines)
            up = self.height(self.shown) + below
            self.shown = self.picture()
            out += f"\033[{up}A" + "".join(f"{row}\033[K\n" for row in self.shown)
            out += f"\033[{below}B" if below else ""
        bar = self.bar.line() if self.bar and self.bar.visible() else ""
        if self.asking is not None:
            bar, width = self.asking, self.size().columns
            while cells(bar) >= width > 1:  # show the end of a long answer
                bar = bar[1:]
            cursor = "\033[?25h"
        else:
            cursor = "\033[?25l" if self.wormhole else ""
        self.last = bar
        # 2026 makes terminals that know it show the whole change at once
        self.write(f"\033[?2026h{out}\033[J{bar}{cursor}\033[?2026l")

    def run(self):
        while not self.stop.wait(0.07 if self.wormhole else 0.2):
            with OUTPUT:
                if not self.stop.is_set():
                    self.draw()


class Bar:
    """A progress bar, only drawn on a terminal. Without a total it shows the time, and the size
    so far if there is one. A passing one shows up if the work takes a moment, and is wiped when
    done. With files, they fly through the animation meanwhile. boxed is for work on the box that
    Screen.stage() shows, and calm for waiting."""

    def __init__(self, verb, total=None, passing=False, files=False, boxed=False, calm=False):
        self.verb, self.passing, self.files = verb, passing, files
        self.boxed, self.calm = boxed, calm
        self.total = total if total is None else max(total, 1)
        self.count, self.start = 0, time.monotonic()
        self.pieces = []  # for the animation, like the rest
        self.moved = 0  # bytes so far, with those of unfinished pieces and failed attempts

    def __enter__(self):
        with OUTPUT:
            if Screen.active:
                Screen.active.bar = self
                if self.files and Screen.active.wormhole:
                    Screen.active.wormhole.leaving = bool(Screen.active.wormhole.box)
                Screen.active.draw()
        return self

    def add(self, n):
        with OUTPUT:
            self.count += n

    def piece(self, marks, size):
        """Begin a piece of size bytes, with files that have these marks. Returns what
        request() needs to report its progress."""
        piece = Piece(self, size)
        with OUTPUT:
            self.pieces.append(piece)
            if Screen.active and Screen.active.wormhole:
                Screen.active.wormhole.marks.extend(marks)
        return piece

    def share(self):
        """How much has been transferred, with the unfinished pieces."""
        return min(sum(piece.share * piece.size for piece in self.pieces) / self.total, 1)

    def visible(self):
        return not self.passing or time.monotonic() - self.start > 0.5

    def line(self, end=False):
        took = max(time.monotonic() - self.start, 0.001)
        if self.total is None:
            size = f"  {human(self.count)}" if self.count else ""
            return f"  {self.verb}  {int(took) // 60}:{int(took) % 60:02d}{size}"
        share = min(self.count / self.total, 1)
        speed = self.count / took
        info = [f" {share * 100:3.0f}%", f"  {human(self.count)} of {human(self.total)}"]
        if end:
            info += [f"  in {took:.0f}s"] if took >= 1 else []
        elif self.count and took > 1:
            left = round((self.total - self.count) / speed)
            info += [f"  {human(int(speed))}/s", f"  {left // 60}:{left % 60:02d} left"]
        while len(info) > 1 and len(self.verb) + len("".join(info)) + 4 > columns():
            info.pop()  # it has to fit on one line, or it can't be redrawn
        info = "".join(info)
        size = min(30, columns() - len(self.verb) - len(info) - 4)
        full = round(size * share)
        bar = style("━" * full, GREEN) + style("━" * (size - full), DIM) if size >= 5 else ""
        return f"  {self.verb} {bar}{info}"

    def __exit__(self, failed, *_):
        with OUTPUT:
            if self.files and not failed:
                Screen.transferred = True
            if Screen.active:
                Screen.active.bar = None
                if failed and Screen.active.wormhole:
                    Screen.active.wormhole.clear()
                if self.passing:
                    Screen.active.draw()
                else:
                    Screen.active.log(self.line(end=True))


# ---------- QR codes ----------

# for versions 1 to 5 at the lowest error correction: how many bytes of data there are in all,
# and how many for error correction. Larger ones are more work, and no link needs them
QR_SIZES = [(19, 7), (34, 10), (55, 15), (80, 20), (108, 26)]
QR_MASKS = [lambda y, x: (y + x) % 2, lambda y, x: y % 2, lambda y, x: x % 3,
            lambda y, x: (y + x) % 3, lambda y, x: (y // 2 + x // 3) % 2,
            lambda y, x: y * x % 2 + y * x % 3, lambda y, x: (y * x % 2 + y * x % 3) % 2,
            lambda y, x: ((y + x) % 2 + y * x % 3) % 2]


def qr_correction(data, n):
    """n Reed-Solomon bytes for data."""
    def times(a, b):
        out = 0
        while b:
            out ^= a * (b & 1)
            a, b = a << 1 ^ (a >> 7) * 0x11D, b >> 1
        return out

    generator, root = [1], 1
    for _ in range(n):
        generator = [a ^ times(b, root) for a, b in zip(generator + [0], [0] + generator)]
        root = times(root, 2)
    rest = [0] * n
    for byte in data:
        factor = byte ^ rest[0]
        rest = [a ^ times(b, factor) for a, b in zip(rest[1:] + [0], generator[1:])]
    return bytes(rest)


def qr_penalty(rows):
    """How hard a code is to scan, by the rules of the standard."""
    size, total = len(rows), 0
    for lines in (rows, list(zip(*rows))):
        for line in lines:
            text = "".join("1" if dark else "0" for dark in line)
            total += sum(len(m[0]) - 2 for m in re.finditer("0{5,}|1{5,}", text))
            total += 40 * len(re.findall("(?=10111010000|00001011101)", text))
    total += 3 * sum(rows[y][x] == rows[y][x + 1] == rows[y + 1][x] == rows[y + 1][x + 1]
                     for y in range(size - 1) for x in range(size - 1))
    dark = sum(map(sum, rows)) / size ** 2
    return total + 10 * int(abs(dark - 0.5) * 20)


def qr_code(text):
    """The rows of a QR code for text, a list of booleans each. True is dark."""
    data = text.encode()
    version = next(v for v, (n, _) in enumerate(QR_SIZES, 1) if len(data) + 2 <= n)
    room, correction = QR_SIZES[version - 1]
    size = 17 + 4 * version
    # 4 says that these are bytes, then come their number, they themselves, and four zeros
    full = (4 << 8 | len(data)).to_bytes(2, "big") + data + b"\0"
    full = (int.from_bytes(full, "big") << 4 & (1 << 8 * len(full)) - 1).to_bytes(len(full), "big")
    full = (full + b"\xec\x11" * room)[:room]
    full += qr_correction(full, correction)
    grid = {}  # the fixed parts, by (row, column)

    def square(top, left, n, dark):
        """Rings around the middle, dark where the distance to it is in dark."""
        for y in range(n):
            for x in range(n):
                if 0 <= top + y < size and 0 <= left + x < size:
                    grid[top + y, left + x] = max(abs(y - n // 2), abs(x - n // 2)) in dark

    for i in range(size):
        grid[6, i] = grid[i, 6] = i % 2 == 0
    for top, left in (-1, -1), (-1, size - 8), (size - 8, -1):
        square(top, left, 9, (0, 1, 3))
    if version > 1:
        square(size - 9, size - 9, 5, (0, 2))

    def add_format(mask):
        bits = value = 1 << 3 | mask  # 1 is the lowest error correction
        for _ in range(10):
            value = value << 1 ^ (value >> 9) * 0x537
        bits = (bits << 10 | value) ^ 0x5412
        for i in range(15):
            dark = bool(bits >> i & 1)
            grid[i if i < 6 else i + 1 if i < 8 else size - 15 + i, 8] = dark
            grid[8, size - 1 - i if i < 8 else 7 if i == 8 else 14 - i] = dark
        grid[size - 8, 8] = True

    add_format(0)  # so these places are taken
    places = [(y, x)  # two columns at a time, up and down by turns, from the right
              for n, right in enumerate([*range(size - 1, 6, -2), 5, 3, 1])
              for y in (range(size) if n % 2 else range(size - 1, -1, -1))
              for x in (right, right - 1) if (y, x) not in grid]
    bits = [byte >> i & 1 for byte in full for i in range(7, -1, -1)]
    bits += [0] * (len(places) - len(bits))
    best = None
    for mask, light in enumerate(QR_MASKS):
        add_format(mask)
        filled = {**grid, **{(y, x): bool(bit) != (not light(y, x))
                             for (y, x), bit in zip(places, bits)}}
        rows = [[filled[y, x] for x in range(size)] for y in range(size)]
        if best is None or qr_penalty(rows) < qr_penalty(best):
            best = rows
    return best


def show_qr(text):
    """Draw a QR code, two rows on each line."""
    rows = qr_code(text)
    side = len(rows) + 4
    rows = [[False] * side] * 2 + [[False] * 2 + row + [False] * 2 for row in rows] \
        + [[False] * side] * 3
    if TERMINAL and (columns() < side + 2 or Screen.size().lines < side // 2 + 3):
        warn("the window is too small for the QR code")
        return
    log()
    for top, bottom in zip(rows[::2], rows[1::2]):
        # light is what is drawn, so without colours it is right on a dark background
        line = "".join(" ▄▀█"[2 * (not a) + (not b)] for a, b in zip(top, bottom))
        log("  " + (f"\033[38;5;231;48;5;16m{line}\033[0m" if COLOR else line))
    log()


def run_tar(cmd, out=None):
    """Run tar, with what it has to say kept out of the animation. True if it worked."""
    # -v lists the files on stdout, or on stderr if the tar itself goes to stdout
    with subprocess.Popen(cmd, stdout=out or subprocess.PIPE,
                          stderr=subprocess.PIPE if out else subprocess.STDOUT) as tar:
        for line in tar.stderr if out else tar.stdout:
            text = line.decode(errors="replace").rstrip()
            (detail if VERBOSE and not text.startswith("tar: ") else log)(text)
    return tar.returncode == 0


class Keys:
    """Calls the function in actions for a key when it is pressed, while other work goes on.
    Does nothing unless wh is in the foreground of a terminal."""

    def __init__(self):
        self.actions, self.stop = {}, threading.Event()
        self.typed = None  # a queue that gets every key instead, while something is asked
        self.thread = self.saved = None

    def foreground(self):
        return WINDOWS or os.tcgetpgrp(sys.stdin.fileno()) == os.getpgrp()

    def start(self):
        try:
            if not (TERMINAL and sys.stdin.isatty() and self.foreground()):
                return
            if not WINDOWS:
                import termios
                self.saved = termios.tcgetattr(sys.stdin)
                self.unbuffered()
        except (OSError, ValueError, ImportError):
            return
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def unbuffered(self):
        """Get keys without Enter. Ctrl-C still works."""
        if self.saved:
            import termios
            import tty
            with contextlib.suppress(OSError, termios.error):
                tty.setcbreak(sys.stdin, termios.TCSADRAIN)
                mode = termios.tcgetattr(sys.stdin)
                mode[3] |= termios.NOFLSH  # or Ctrl-C throws away the rest of a drawing
                termios.tcsetattr(sys.stdin, termios.TCSADRAIN, mode)

    def ordinary(self):
        """Put the terminal back as it was, unless the shell has it now."""
        if self.saved:
            import termios
            with contextlib.suppress(OSError, termios.error):
                if self.foreground():
                    termios.tcsetattr(sys.stdin, termios.TCSADRAIN, self.saved)

    def read(self):
        """The keys pressed in the next moment, or None if the terminal is gone."""
        if WINDOWS:
            import msvcrt
            if not msvcrt.kbhit():
                self.stop.wait(0.05)
                return ""
            key = msvcrt.getwch()
            if key == "\0" or key == "\xe0" and msvcrt.kbhit():
                msvcrt.getwch()  # an arrow or function key comes as two
                return ""
            return key
        import select
        fd = sys.stdin.fileno()
        if select.select([fd], [], [], 0.2)[0]:
            if self.foreground():
                data = os.read(fd, 1024)
                # without the codes for arrows and such
                return re.sub(r"\033(\[[\d;]*.|O.)?", "", self.decoder.decode(data)) if data else None
            self.stop.wait(0.5)  # moved to the background: the keys are for the shell
        return ""

    def run(self):
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        try:
            while not self.stop.is_set():
                keys = self.read()
                for key in [None] if keys is None else keys:
                    typed = self.typed
                    if typed:
                        typed.put(key)
                    elif key and key.lower() in self.actions:
                        self.actions[key.lower()]()
                if keys is None:
                    return
        except (OSError, ValueError):
            if self.typed:
                self.typed.put(None)  # the terminal is gone

    def close(self):
        self.stop.set()
        if self.thread:
            self.thread.join(1)
        self.ordinary()


def hours(text):
    """-e takes 6 as well as 6h, as it used to."""
    return int(text.lower().removesuffix("h"))


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def ask(prompt):
    try:
        return Screen.prompt(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        sys.exit("wh: cancelled")


def result(future):
    """future.result(), but Ctrl-C also works during it on Windows."""
    while not wait([future], timeout=0.5).done:
        pass
    return future.result()


def hkdf(key: bytes, salt: bytes, info: bytes, n: int) -> bytes:
    return HKDF(algorithm=SHA256(), length=n, salt=salt, info=info).derive(key)


# ---------- RFC 8188 encryption (matches wormhole-crypto) ----------

def encrypted_size(n: int) -> int:
    return HEADER_LEN + n + (TAG + 1) * math.ceil(n / REC_DATA)


def ece_keys(master: bytes, salt: bytes):
    """The cipher, and a function giving the nonce for each record number."""
    aes = AESGCM(hkdf(master, salt, b"Content-Encoding: aes128gcm\0", 16))
    base = hkdf(master, salt, b"Content-Encoding: nonce\0", 12)
    head, tail = base[:8], struct.unpack(">I", base[8:])[0]
    return aes, lambda seq: head + struct.pack(">I", tail ^ seq)


def ece_stream(path: str, master: bytes, salt: bytes, start=0, size=None):
    """Yield the encrypted stream: header, then records. Deterministic for a given salt.
    With start and size, only that part of the file is encrypted."""
    aes, nonce = ece_keys(master, salt)
    yield salt + struct.pack(">IB", RS, 0)
    with open(path, "rb") as f:
        f.seek(start)
        left = os.fstat(f.fileno()).st_size - start if size is None else size

        def read():
            nonlocal left
            data = f.read(min(REC_DATA, left))
            left -= len(data)
            return data

        cur, seq = read(), 0
        while cur:
            nxt = read()
            pad = b"\x01" if nxt else b"\x02"  # 1 = more records follow, 2 = last
            yield aes.encrypt(nonce(seq), cur + pad, None)
            cur, seq = nxt, seq + 1
        if left:
            sys.exit("wh: file changed during upload, aborting")


def plain_size(enc: int) -> int:
    """The opposite of encrypted_size()."""
    return enc - HEADER_LEN - (TAG + 1) * math.ceil((enc - HEADER_LEN) / RS)


def ece_salt(header):
    if header[16:] != struct.pack(">IB", RS, 0):
        raise ValueError("unexpected encryption header")
    return header[:16]


def ece_decrypt(read, enc_len: int, master: bytes, salt: bytes, out, seq=0):
    """Decrypt one file of enc_len bytes, with its header, from read(n) into the file object
    out. The header has been read already, and so have the first seq records."""
    aes, nonce = ece_keys(master, salt)
    left = enc_len - HEADER_LEN - seq * RS
    while left:
        n = min(RS, left)
        left -= n
        rec = aes.decrypt(nonce(seq), read(n), None).rstrip(b"\0")
        if rec[-1:] != (b"\x01" if left else b"\x02"):  # 2 marks the last record
            raise ValueError("file is cut short")
        out.write(rec[:-1])
        seq += 1


def pieces(chunks, plen):
    """Regroup chunks of bytes into pieces of plen bytes."""
    buf = bytearray()
    for chunk in chunks:
        buf += chunk
        while len(buf) >= plen:
            yield bytes(buf[:plen])
            del buf[:plen]
    if buf:
        yield bytes(buf)


def piece_length(enc: int) -> int:
    k = 16384
    base = k if enc < 1024 else max(k, 1 << math.floor(math.log2(enc / 1024) + 0.5))
    return int(max(base, math.ceil(min(enc, 5e6) / k) * k))


# ---------- torrent descriptor ----------

def bencode(v) -> bytes:
    if isinstance(v, int):
        return b"i%de" % v
    if isinstance(v, str):
        v = v.encode()
    if isinstance(v, bytes):
        return b"%d:%s" % (len(v), v)
    if isinstance(v, list):
        return b"l" + b"".join(map(bencode, v)) + b"e"
    if isinstance(v, dict):
        return b"d" + b"".join(bencode(k) + bencode(v[k]) for k in sorted(v)) + b"e"
    raise TypeError(type(v))


def bdecode(b: bytes):
    def item(i):
        c = b[i:i + 1]
        if c == b"i":
            end = b.index(b"e", i)
            return int(b[i + 1:end]), end + 1
        if c in (b"l", b"d"):
            out, i = [], i + 1
            while b[i:i + 1] != b"e":
                v, i = item(i)
                out.append(v)
            return (out if c == b"l" else dict(zip(out[::2], out[1::2]))), i + 1
        colon = b.index(b":", i)
        end = colon + 1 + int(b[i:colon])
        return b[colon + 1:end], end
    return item(0)[0]


def build_torrent(name, lengths, plen, hashes, nonce_hex, created, paths=None, note=""):
    """lengths are the encrypted sizes. paths is only for several files: a list of parts each."""
    info = {"name": os.fsencode(name), "nonce": nonce_hex,
            "piece length": plen, "pieces": b"".join(hashes), "private": 1}
    if paths:
        info["name"] = "torrent"  # the website takes this off again
        info["files"] = [{"length": n, "path": [os.fsencode(part) for part in parts]}
                         for n, parts in zip(lengths, paths)]
    else:
        info["length"] = lengths[0]
    announce = b"wss://wormhole.app/websocket"
    torrent = {"announce": announce, "announce-list": [[announce]],
               "created by": "WebTorrent/0108", "creation date": created,
               "info": info, "private": 1, "url-list": []}
    if note:
        torrent["comment"] = note
    return bencode(torrent), hashlib.sha1(bencode(info)).hexdigest()


def encrypt_meta(master, room_salt, data):
    iv = secrets.token_bytes(16)
    return iv + AESGCM(hkdf(master, room_salt, b"metadata", 16)).encrypt(iv, data, None)


def decrypt_meta(master, room_salt, data):
    return AESGCM(hkdf(master, room_salt, b"metadata", 16)).decrypt(data[:16], data[16:], None)


def round_size_mb(n):
    mb, scale = n / 1e6, 1
    qty = round(mb)
    while qty > 100:
        scale *= 10
        qty = round(mb / scale)
    return qty * scale


# ---------- HTTP ----------

class RequestFailed(SystemExit):
    """Ends the program with a message unless something catches it to try again. status is the
    HTTP status code, or None if there was no proper answer."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status

    def temporary(self):
        return self.status is None or self.status in (408, 429) or self.status >= 500


def pause(attempt):
    """Wait a moment after a failed attempt, longer each time."""
    time.sleep(0.5 * 2 ** (attempt - 1))


def request(url, method="GET", body=None, headers=None, raw=False, retries=5,
            errors=None, progress=None):
    """errors maps HTTP status codes to friendlier messages. progress is called with 0 when an
    attempt begins, and then with the size of each part of the body that was sent, or received
    if there is none to send."""
    hdrs = {"User-Agent": UA, **(headers or {})}
    data = body
    if body is not None and not raw:
        data = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
    if progress and data is not None:
        hdrs["Content-Length"] = str(len(data))

    def sending():
        view = memoryview(data)
        for i in range(0, len(view), BLOCK):
            yield view[i:i + BLOCK]
            progress(len(view[i:i + BLOCK]))

    def receiving(r):
        out = bytearray()
        while block := r.read(BLOCK):
            out += block
            progress(len(block))
        if r.length:  # unlike read() for everything, this doesn't notice by itself
            raise http.client.IncompleteRead(bytes(out), r.length)
        return bytes(out)

    for attempt in range(1, retries + 1):
        try:
            if progress:
                progress(0)
            req = urllib.request.Request(url, headers=hdrs, method=method,
                                         data=sending() if progress and data is not None else data)
            began = time.monotonic()
            with urllib.request.urlopen(req, timeout=120) as r:
                out = receiving(r) if progress and data is None else r.read()
                detail(f"{method} {url} -> {r.status}, {time.monotonic() - began:.2f}s")
                return json.loads(out) if out and not raw else out
        except urllib.error.HTTPError as e:
            try:
                msg = e.read().decode(errors="replace")[:300]
            except (OSError, http.client.HTTPException):
                msg = ""
            detail(f"{method} {url} -> {e.code} {msg}")
            if e.code in (errors or {}):
                raise RequestFailed(f"wh: {errors[e.code]}", e.code)
            failed = RequestFailed(f"wh: {method} {url} -> HTTP {e.code}: {msg}", e.code)
        except (OSError, http.client.HTTPException) as e:  # also if it breaks off halfway
            detail(f"{method} {url} failed: {e}")
            failed = RequestFailed(f"wh: {method} {url} failed: {e}")
        except ValueError:  # often the login page of a public Wi-Fi network
            raise RequestFailed(f"wh: {method} {url} gave an unexpected answer. Does this "
                                "network need you to log in first?")
        if attempt == retries or not failed.temporary():
            raise failed
        pause(attempt)


@contextlib.contextmanager
def workers():
    """Threads for requests. If something goes wrong they aren't waited for, because that can
    take minutes on a bad connection."""
    pool = ThreadPoolExecutor(PARALLEL)
    try:
        yield pool
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def too_big(enc_len):
    plen = piece_length(enc_len)
    return math.ceil(enc_len / plen) * plen > MAX_CLOUD  # how the website counts it


def keep_online(url, auth, stop):
    """Tell the server every 30 seconds that the sender is still there, like the website."""
    while True:
        try:
            request(url, "PATCH", headers=auth, retries=1)
        except RequestFailed:
            pass  # only a status, never worth stopping an upload for
        if stop.wait(30):
            return


def needs_split(size):
    return too_big(encrypted_size(size))


def upload(path, name, lifetime=None, max_downloads=None, start=0, size=None, on_ready=None,
           files=None, note="", known=None):
    """Upload a file, or size bytes of it from start, and return the link.
    files is for sending several as they are instead: a list of (path, name with folders).
    on_ready gets the link as soon as it can be shared, before the upload itself, and a dict
    with when it expires and how many downloads it allows.
    note is shown when receiving with wh. It isn't a file by itself, see main().
    known is what to remember about the link, other than usual."""
    if files:
        sources = [(f, 0, os.path.getsize(f), secrets.token_bytes(16)) for f, _ in files]
    else:
        size = os.path.getsize(path) if size is None else size
        sources = [(path, start, size, secrets.token_bytes(16))]
    size = sum(n for _, _, n, _ in sources)
    lengths = [encrypted_size(n) for _, _, n, _ in sources]
    enc_len = sum(lengths)
    plen = piece_length(enc_len)
    master = secrets.token_bytes(16)   # goes in the URL fragment only
    room_salt = secrets.token_bytes(16)

    def encrypted():
        """All files in a row, each encrypted by itself. The same bytes every time."""
        for f, begin, n, salt in sources:
            yield from ece_stream(f, master, salt, begin, n)

    # pass 1: hash encrypted pieces (streamed, nothing kept in memory)
    step(f"encrypting {name} ({human(size)})…")
    hashes = []
    with Bar("encrypting", enc_len, passing=True) as bar:
        for p in pieces(encrypted(), plen):
            hashes.append(hashlib.sha1(p).digest())
            bar.add(len(p))
    detail(f"{plural(len(hashes), 'piece')} of up to {human(plen)}")
    torrent, info_hash = build_torrent(name, lengths, plen, hashes, secrets.token_hex(16),
                                       int(time.time()), [n.split("/") for _, n in files or []], note)

    room_req = {"readerToken": b64(hkdf(master, room_salt, b"authentication", 16)),
                "salt": b64(room_salt)}
    room = request(f"{API}/room", "POST", room_req, retries=3)  # if offline, say so soon
    rid = room["id"]
    expires = (room.get("expiresAtTimestampMs") or 0) / 1000
    created = expires - room["lifetime"] if expires and room.get("lifetime") else time.time()
    entry = {"room": rid, "key": b64url(master),
             "token": b64(base64.b64decode(room["writerToken"])), "name": name,
             "size": size, "created": created, "expires": expires or created + EXPIRE[24],
             "done": False, "group": None, "part": 0, **(known or {})}
    remember(entry)  # now, so it can also be deleted if wh doesn't get to do that
    auth = writer(entry)

    link = room_link(rid, master)
    stop = threading.Event()
    threading.Thread(target=keep_online, daemon=True,
                     args=(f"{API}/room/{rid}/uploader-online", auth, stop)).start()
    try:
        # expiry and download limit can't be set at creation, they have their own endpoint
        for key, value in (("lifetime", lifetime), ("maxDownloads", max_downloads)):
            if value:
                request(f"{API}/room/{rid}/expiration", "PATCH", {key: value}, headers=auth)
        if lifetime:
            entry["expires"] = created + lifetime
            remember(entry)
        request(f"{API}/room/{rid}", "PATCH", {
            "infoHash": info_hash,
            "encryptedTorrentFile": b64(encrypt_meta(master, room_salt, torrent)),
            "multiFile": len(sources) > 1,
            "sizeMb": round_size_mb(enc_len),
        }, headers={**auth, "Accept": "application/json",
                    "Origin": SITE, "Referer": SITE + "/"})
        if on_ready:
            on_ready(link, {"expires": entry["expires"],
                            "downloads": max_downloads or room.get("maxDownloads")})

        tokens = []
        while len(tokens) < len(hashes):
            n = min(10, len(hashes) - len(tokens))
            tokens += request(f"{API}/room/{rid}/b2/auth-upload", "POST",
                              {"numTokens": n}, headers=auth)

        marks = piece_marks(list(zip([file_mark(n) for _, n in files or [(path, name)]], lengths)),
                            plen)

        # pass 2: re-encrypt (same salt = identical bytes) and upload pieces to B2
        def put(i, data):
            if hashlib.sha1(data).digest() != hashes[i]:
                sys.exit("wh: file changed during upload, aborting")
            piece = bar.piece(marks[i], len(data))
            for attempt in range(1, 8):
                tok = tokens[i]
                try:
                    request(tok["uploadUrl"], "POST", data, raw=True, retries=1, progress=piece, headers={
                        "Authorization": tok["authorizationToken"],
                        "X-Bz-File-Name": f"{rid}/{i}",
                        "X-Bz-Content-Sha1": hashes[i].hex(),
                        "Content-Type": "application/octet-stream",
                    })
                    break
                except RequestFailed as e:
                    if attempt == 7 or not (e.temporary() or e.status == 401):
                        raise
                pause(attempt)
                # B2 wants a new address after a failure, the old one may be busy or expired
                with contextlib.suppress(RequestFailed):
                    tokens[i] = request(f"{API}/room/{rid}/b2/auth-upload", "POST",
                                        {"numTokens": 1}, headers=auth, retries=1)[0]
            bar.add(len(data))

        with Bar("uploading", enc_len, files=True) as bar, workers() as pool:
            batch = []
            for i, p in enumerate(pieces(encrypted(), plen)):
                batch.append(pool.submit(put, i, p))
                if len(batch) >= PARALLEL * 2:  # keep memory bounded
                    result(batch.pop(0))
            for f in batch:
                result(f)

        request(f"{API}/room/{rid}/b2/finish-upload", "POST", {"success": True}, headers=auth,
                retries=7)
        entry["done"] = True
        remember(entry)
    except BaseException:
        # or anyone who already has the link would wait for the rest until it expires
        warn("upload stopped, removing the link…")
        try:
            request(f"{API}/room/{rid}", "DELETE", headers=auth, retries=2)
            forget(rid)
        except RequestFailed as e:
            warn(e)
        raise
    finally:
        stop.set()
    return link


# ---------- links sent from here ----------

# One small file for each link, until it expires, so that it can be listed, changed and deleted.
# They have the key too, so that --list can show the whole link again: only this user can read them.

def links_folder():
    base = os.environ.get("LOCALAPPDATA") if WINDOWS else os.environ.get("XDG_STATE_HOME")
    return os.path.join(base or os.path.expanduser("~/.local/state"), "wh", "links")


def link_file(rid):
    if not ROOM.fullmatch(rid):
        raise ValueError("unexpected room id")  # it becomes a file name
    return os.path.join(links_folder(), f"{rid}.json")


warn_once = functools.cache(warn)


def remember(entry):
    """Write down a link, or what has changed about it."""
    try:
        path = link_file(entry["room"])
        os.makedirs(links_folder(), exist_ok=True)
        os.chmod(links_folder(), 0o700)
        fd, new = tempfile.mkstemp(dir=links_folder())  # only for this user to read
        with open(fd, "w", encoding="utf-8") as f:
            json.dump(entry, f, indent=2)
        os.replace(new, path)
    except (OSError, ValueError) as e:
        warn_once(f"this can't be listed or changed later: {e.strerror or e}"
                  if isinstance(e, OSError) else f"this can't be listed or changed later: {e}")


def forget(rid):
    with contextlib.suppress(OSError, ValueError):
        os.remove(link_file(rid))


def sent_links():
    """What is known about the links sent from here, oldest first. Expired ones are removed."""
    entries = []
    for path in glob.glob(os.path.join(glob.escape(links_folder()), "*.json")):
        try:
            with open(path, encoding="utf-8") as f:
                entry = json.load(f)
            if entry["expires"] < time.time():
                os.remove(path)
            else:
                entries.append({"key": entry.get("key"), **{key: entry[key] for key in (
                    "room", "token", "name", "size", "created", "expires", "done", "group",
                    "part")}})  # links sent with older versions of wh have no key
        except (OSError, ValueError, KeyError, TypeError):
            pass  # another wh just removed it, or it isn't ours
    return sorted(entries, key=lambda entry: entry["created"])


def same_upload(entry, entries):
    """All links of the upload that entry is from, with the one that was shared first."""
    if not entry["group"]:
        return [entry]
    return sorted((e for e in entries if e["group"] == entry["group"]), key=lambda e: e["part"])


def writer(entry):
    return {"Authorization": "Bearer sync-v1 " + entry["token"]}


def shown_name(entry):
    return safe_part(os.fsencode(entry["name"]))


def uploads(entries):
    """One entry for each upload, oldest first, in the order --list numbers them. For a split
    upload it is the index, or one of the parts if it broke off before the index was sent."""
    seen, firsts = set(), []
    for entry in entries:
        if entry["group"] in seen:
            continue
        if entry["group"]:
            seen.add(entry["group"])
        firsts.append(same_upload(entry, entries)[0])
    return firsts


def list_links():
    entries, rows = sent_links(), []
    for number, first in enumerate(uploads(entries), 1):
        expires = min(e["expires"] for e in same_upload(first, entries))
        whole = first["done"] and not first["part"]
        rows.append((f"{number}", shown_name(first), human(first["size"]),
                     f"expires {expiry(expires)}" + ("" if whole else ", not fully uploaded"),
                     room_link(first["room"], base64.urlsafe_b64decode(first["key"] + "=="))
                     if first["key"] and not first["part"] else first["room"]))
    if not rows:
        return log("no links sent from here that still work")
    widths = [max(map(cells, column)) for column in zip(*rows)]
    for number, *middle, last in rows:
        print("  ".join([style(number.rjust(widths[0]), BOLD, CYAN)]
                        + [text + " " * (width - cells(text))
                           for text, width in zip(middle, widths[1:])] + [last]))
    sys.stdout.flush()
    log(f"\nto delete or change one: wh --delete {style('N', BOLD, CYAN)}, "
        f"wh --change {style('N', BOLD, CYAN)} -e 1")


def find_link(text, entries):
    """(room id, key or None, what is known about it or None) for a link, code, room id or
    a number from --list."""
    text = text.strip().strip("<>\"'")
    if re.fullmatch(r"\d{1,4}", text):  # room ids are longer
        firsts = uploads(entries)
        if not 1 <= int(text) <= len(firsts):
            sys.exit(f"wh: there is no {text} in --list" + (
                f", it goes up to {len(firsts)}" if firsts else ", it is empty"))
        entry = firsts[int(text) - 1]
        return entry["room"], None, entry
    if not ROOM.fullmatch(text):
        link = parse_link(text)
        if not link:
            sys.exit(f"wh: that isn't a wormhole.app link, code or room: {text}")
    else:
        link = text, None
    return *link, next((e for e in entries if e["room"] == link[0]), None)


def delete_room(rid, auth):
    """Delete a room, if that hasn't happened yet."""
    try:
        request(f"{API}/room/{rid}", "DELETE", headers=auth)
    except RequestFailed as e:
        if e.status not in (404, 410):
            raise


def delete_unknown(rid, master):
    """Delete a link that was sent from somewhere else, or so long ago that it isn't known any
    more. The link is enough for that."""
    auth, torrent, _ = open_room(rid, master, wait=False)
    files = torrent_files(torrent[b"info"])
    if is_index(files):
        # the parts are only listed in there
        with tempfile.TemporaryDirectory(prefix="wh-") as tmp:
            try:
                path = os.path.join(tmp, "index")
                with open(path, "wb") as f:
                    Download(rid, master).run(lambda _: contextlib.nullcontext((f, 0)))
                parts = parse_index(path)[1]
                for _, (part, key) in parts:
                    salt = base64.b64decode(request(f"{API}/room/{part}/salt")["salt"])
                    delete_room(part, reader(key, salt))
            except (RequestFailed, InvalidTag, OSError, ValueError, TypeError, KeyError) as e:
                detail(e)
                warn("not all parts could be deleted, the others stay until they expire")
    delete_room(rid, auth)
    return files[-1][0][-1].removesuffix(".parts.txt") if len(files) < 3 \
        else plural(len(files), "file")


def delete_links(texts):
    """Delete links. All of them are tried, even if one doesn't work."""
    entries, failed = sent_links(), False
    for rid, master, entry in [find_link(text, entries) for text in texts]:
        try:
            if entry:
                for e in same_upload(entry, entries):
                    delete_room(e["room"], writer(e))
                    forget(e["room"])
                done(f"deleted {shown_name(entry)}")
            elif master:
                done(f"deleted {delete_unknown(rid, master)}")
            else:
                warn(f"{rid} wasn't sent from here, or has expired. If it still works, give the "
                     "whole link")
                failed = True
        except (RequestFailed, InvalidTag, KeyError, TypeError, ValueError) as e:
            warn(f"{rid} not deleted: {str(e).removeprefix('wh: ')}")
            failed = True
    if failed:
        sys.exit(1)


def change_link(text, lifetime=None, max_downloads=None):
    """Change when a link sent from here expires, and how many downloads it allows."""
    entries = sent_links()
    rid, _, entry = find_link(text, entries)
    if not entry:
        sys.exit(f"wh: {rid} wasn't sent from here, or has expired. Only the computer that sent a "
                 "link can change it")
    group = same_upload(entry, entries)
    errors = {404: USED_UP, 410: USED_UP}
    used = max(room["maxDownloads"] - room["remainingDownloads"] for room in (
        request(f"{API}/room/{e['room']}", headers=writer(e), errors=errors) for e in group))
    # both count from the beginning, and once a link has ended it can't be brought back
    over = [f"it was sent more than {plural(lifetime // 3600, 'hour')} ago"] if lifetime \
        and min(e["created"] for e in group) + lifetime <= time.time() else []
    if max_downloads and used >= max_downloads:
        over.append(f"it has been downloaded {plural(used, 'time')} already")
    if over:
        warn(f"this ends the link now, because {' and '.join(over)}")
        if not sys.stdin.isatty():
            sys.exit("wh: nothing changed. To end it, use --delete")
        if ask("end it? [y/N] ").lower() not in ("y", "yes"):
            sys.exit("wh: nothing changed")
        return delete_links([rid])
    for e in group:
        for key, value in (("lifetime", lifetime), ("maxDownloads", max_downloads)):
            if value:
                request(f"{API}/room/{e['room']}/expiration", "PATCH", {key: value},
                        headers=writer(e), errors=errors)
        if lifetime:
            e["expires"] = e["created"] + lifetime
            remember(e)
    news = [f"expires {expiry(min(e['expires'] for e in group))}"] if lifetime else []
    if max_downloads:
        news.append(f"{plural(max_downloads - used, 'download')} left")
    done(f"{shown_name(group[0])}: {', '.join(news)}")


# ---------- splitting ----------

def choose_split(name, size):
    """Explain what splitting means for the recipient. True to split, False for the website."""
    count = math.ceil(size / PART)
    log()
    warn(style(f"{name} is {human(size)}, but a Wormhole link can only store "
               f"{human(MAX_CLOUD)}.", BOLD))
    log(f"""
wh can split it into {count} parts. You still share one link, but the recipient needs
wh too: {REPO}
Without it they would have to download {count} files and join them by hand.
""")
    if not sys.stdin.isatty():  # no point showing choices that can't be made
        sys.exit("wh: nothing uploaded. Add --split to split without being asked")
    log(f"  {style('1', BOLD, CYAN)}  split it: the recipient has wh, or will install it")
    if size <= SITE_MAX:
        log(f"  {style('2', BOLD, CYAN)}  use the website instead: works for anyone, but you have to keep the page")
        log("     open until they have finished downloading")
    else:
        log(f"     (the website is no alternative here, its limit is {human(SITE_MAX)})")
    log(f"  {style('q', BOLD, CYAN)}  cancel\n")
    while True:
        answer = ask("choose: ").lower()
        if answer == "1":
            return True
        if answer == "2" and size <= SITE_MAX:
            return False
        if answer in ("q", ""):
            sys.exit("wh: cancelled, nothing uploaded")


def use_website(sources, packed):
    """Open the website. packed is a temporary file to use instead of sources, if there is one:
    it has to be kept."""
    if packed:
        name = free_name(os.path.basename(packed), os.getcwd())
        step(f"saving {name} here, so you can drop it on the website…")
        shutil.move(packed, name)
        sources = [os.path.abspath(name)]
    log(f"\ndrop this on {style(SITE, BOLD, CYAN)} and keep the page open until the download has finished:")
    for src in sources:
        log(f"  {src}")
    if WINDOWS:
        os.startfile(SITE)
    elif shutil.which("open" if MAC else "xdg-open"):
        subprocess.run(["open" if MAC else "xdg-open", SITE], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def unpack_command(name):
    """Shell command to unpack one of our archives without wh, or None."""
    q = shlex.quote(name)
    if name.endswith((".tar.gz.gpg", ".tar.gpg")):
        return f"gpg -d {q} | tar -x{'z' if name.endswith('.gz.gpg') else ''}"
    if name.endswith(".zip.gpg"):
        z = shlex.quote(name[:-len(".gpg")])
        return f"gpg -o {z} -d {q} && unzip {z}"
    if name.endswith((".tar.gz", ".tar")):
        return f"tar -xf {q}"
    if name.endswith(".gpg"):
        return f"gpg -o {shlex.quote(name[:-len('.gpg')])} -d {q}"
    return f"unzip {q}" if name.endswith(".zip") else None


def make_index(name, size, parts, expires, note=""):
    """Text that wh can parse and a person can follow. parts is a list of (size, link)."""
    name = safe_part(name.encode(errors="replace"))
    files = [f"{name}.part{i:03d}" for i in range(1, len(parts) + 1)]
    joined, q = "+".join(f'"{f}"' for f in files), shlex.quote(name)
    steps = [f"Linux or Mac:  cat {' '.join(map(shlex.quote, files))} > {q}",
             f'     Windows:       copy /b {joined} "{name}"']
    command = unpack_command(name)
    if command:
        steps.append(f"  3. Unpack it:  {command}")
    lines = [INDEX_MAGIC, "",
             f"{name} was too big for one link, so it was sent in {len(parts)} parts.", "",
             # indented, so nothing in it can pass for one of the fields below
             *(["The sender left a note. To read it, run gpg -d on this file, with the password:",
                "", note, ""] if note.startswith(PGP_MESSAGE) else
               ["Note from the sender:", *(f"  {n}" for n in note.splitlines()), ""]
               if note else []),
             f"The easy way: install wh from {REPO}",
             "then run wh and paste the link that gave you this file.", "",
             "By hand:",
             "  1. Open each link below and download the file.",
             "  2. Join them in order:", "     " + "\n".join(steps), "",
             f"The first link expires {expires}.", "",
             f"name: {name}", f"size: {size}"]
    return "\n".join(lines + [f"part: {n} {link}" for n, link in parts]) + "\n"


def parse_index(path):
    """(name, [(size, link)]) if path is an index made by make_index, else None."""
    if os.path.getsize(path) > 1e6:
        return None
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    if lines[:1] != [INDEX_MAGIC]:
        return None
    name, size, parts = None, None, []
    for line in lines:
        key, _, value = line.partition(": ")
        if key == "name":
            name = safe_part(value.encode())
        elif key == "size":
            size = int(value)
        elif key == "part":
            n, link = value.split()
            parts.append((int(n), parse_link(link)))
    if not name or not parts or any(n <= 0 or not link for n, link in parts) \
            or sum(n for n, _ in parts) != size:
        raise ValueError("the list of parts is incomplete")
    return name, parts


def upload_split(path, name, lifetime=None, max_downloads=None, on_ready=None, note=""):
    """Upload path in parts, then an index of them. Returns the link to the index.
    on_ready only gets it at the end, because the index needs the links to all parts."""
    before = os.stat(path)
    size = before.st_size
    count = math.ceil(size / PART)
    lifetime = lifetime or EXPIRE[24]  # the longest there is
    expires = time.time() + lifetime      # when the first part goes
    parts = []
    known = {"name": name, "size": size, "group": secrets.token_hex(8)}
    for i in range(count):
        start = i * PART
        n = min(PART, size - start)
        for attempt in range(3):
            if time.time() > expires:
                sys.exit("wh: the first part expired before the last was uploaded")
            try:
                link = upload(path, f"{name}.part{i + 1:03d}", lifetime, max_downloads, start, n,
                              known={**known, "part": i + 1})
                break
            except RequestFailed as e:
                if attempt == 2:
                    if parts:
                        warn(f"{plural(len(parts), 'part')} sent already. To delete them instead of "
                             f"letting them expire: wh --delete {parse_link(parts[0][1])[0]}")
                    raise
                warn(e)
                step(f"trying part {i + 1} again…")
                time.sleep(10)
        now = os.stat(path)
        if (now.st_size, now.st_mtime_ns) != (before.st_size, before.st_mtime_ns):
            sys.exit("wh: file changed during upload, aborting")
        parts.append((n, link))
    until = time.strftime("%Y-%m-%d %H:%M %Z", time.localtime(expires))
    with tempfile.TemporaryDirectory(prefix="wh-") as tmp:
        index = os.path.join(tmp, "index")
        with open(index, "w", encoding="utf-8") as f:
            f.write(make_index(name, size, parts, until, note))
        link = upload(index, f"{name}.parts.txt", lifetime, max_downloads, note=note, known=known)
    if on_ready:
        on_ready(link, {"expires": expires, "downloads": max_downloads, "parts": count})
    return link


# ---------- receiving ----------

def parse_link(text):
    """(room id, master key) if text is a wormhole.app link or the code from one, else None."""
    text = text.strip().strip("<>\"'")
    m = LINK.fullmatch(text) or CODE.fullmatch(text.removeprefix("wh "))
    if not m:
        return None
    try:
        key = base64.urlsafe_b64decode((m[2] or "") + "==")
    except ValueError:
        key = b""
    if len(key) != 16:
        sys.exit("wh: that link is incomplete: it must include everything after the #")
    return m[1], key


def note_file(note):
    return (note + "\n").encode()


def room_link(rid, master):
    return f"{SITE}/{rid}#{b64url(master)}"


def link_code(link):
    """The short form of a link that wh also takes. It needs no quotes in a shell."""
    return link.removeprefix(SITE + "/").replace("#", ".")


def safe_part(raw: bytes) -> str:
    """One component of a sender-chosen path, made safe to create and to print."""
    bad = '/\\<>:"|?*' if WINDOWS else "/"
    part = "".join(c if c.isprintable() and c not in bad else "_"
                   for c in raw.decode(errors="replace"))
    if WINDOWS:
        part = part.rstrip(". ")  # Windows drops these
        if RESERVED.fullmatch(part.split(".")[0].rstrip()):
            part = "_" + part
    return "_" if part in ("", ".", "..") else part


def listing(items, everything=False):
    """Box rows naming items, a list of (name, details). Only the first few, or everything."""
    shown = items if everything or len(items) <= 6 else items[:5]
    rows = [f"{name}  ({info})" for name, info in shown]
    if len(items) > len(shown):
        rows.append(f"and {len(items) - len(shown):,} more")
    return [("Files" if i == 0 and len(items) > 1 else "File" if i == 0 else "", row)
            for i, row in enumerate(rows)]


def clean_note(text):
    """A note without anything that could upset a terminal."""
    lines = ("".join(c for c in line.replace("\t", " ") if c.isprintable()).rstrip()
             for line in text.splitlines())
    return "\n".join(lines).strip()


def gpg_text(args, password, text):
    """Pipe a short text through gpg with a password. None if that didn't work out."""
    if not shutil.which("gpg"):
        return None
    res = subprocess.run(["gpg", "--quiet", *GPG_PASSWORD, *args], capture_output=True,
                         input=password.encode() + b"\n" + text.encode(errors="replace"))
    return res.stdout.decode(errors="replace") if res.returncode == 0 else None


def lock_note(note, password):
    """The note encrypted with the password, as text."""
    locked = gpg_text(["--armor", *GPG_ENCRYPT], password, note)
    if not locked:
        sys.exit("wh: encrypting the note failed, nothing uploaded")
    return locked.replace("\r", "").strip()


class Note:
    """The note that came with a download. text is empty while it is locked by a password."""

    def __init__(self, sent):
        self.sent, self.text, self.path = sent, "", None  # path: its copy for browsers
        self.locked = sent.startswith(PGP_MESSAGE) and len(sent) < 5000
        if not self.locked:
            self.show(sent)
            self.sent = self.text

    def show(self, text):
        if len(text) <= NOTE_MAX and clean_note(text) == text:  # or it isn't made by wh
            self.text = text

    def unlock(self, password):
        """Whether the password was right."""
        text = gpg_text(["--decrypt"], password, self.sent)
        if text is None:
            return False
        self.locked = False
        self.show(text.replace("\r", ""))
        return True

    def ask(self, name, passwords):
        """Ask for the password, and add it to passwords if it is right."""
        if not self.locked or not shutil.which("gpg"):
            return
        Screen.stage(LOCK_MARK)
        while self.locked:
            try:
                pw = Screen.prompt(f"password for {name} (empty to skip): ", hidden=True)
            except EOFError:
                pw = ""
            except KeyboardInterrupt:
                sys.exit("wh: cancelled")
            if not pw:
                Screen.stage(None)
                return
            if self.unlock(pw):
                passwords.append(pw)
                Screen.stage(TEXT_MARK)  # the note
            else:
                warn("wrong password, try again")
                Screen.shake()

    def rows(self):
        return [("Note", "locked, needs the password")] if self.locked else note_rows(self.text)


def note_rows(note):
    """Box rows with the whole note, wrapped."""
    width = max(columns() - 18, 20)
    rows = []
    for line in note.splitlines():
        # wide characters take two columns, which textwrap doesn't know
        rows += textwrap.wrap(line, width if cells(line) == len(line) else width // 2) or [""]
    return [("" if i else "Note", row) for i, row in enumerate(rows)]


USED_UP = "that link has expired or reached its download limit"


def reader(master, salt):
    return {"Authorization": "Bearer sync-v1 " + b64(hkdf(master, salt, b"authentication", 16))}


def open_room(rid, master, wait=True):
    """Wait until the upload is complete, then return (auth headers, torrent, room). Without
    wait, only until it is known what will be uploaded."""
    errors = {403: "the key in that link is wrong, check that you copied all of it",
              404: "no such link, check that you copied all of it", 410: USED_UP}
    salt = base64.b64decode(request(f"{API}/room/{rid}/salt", retries=3,
                                    errors=errors)["salt"])
    auth = reader(master, salt)
    waiting = False
    with contextlib.ExitStack() as animation:
        while True:
            room = request(f"{API}/room/{rid}", headers=auth, errors=errors)
            if room["cloudState"] == "upload-failed":
                sys.exit("wh: this was never fully uploaded, so it only works in a browser while "
                         "the sender keeps their page open")
            if room.get("encryptedTorrentFile") and (room["cloudState"] == "uploaded" or not wait):
                break
            if not waiting:
                step("the sender is still uploading, waiting…")
                waiting = True
                errors[404] = errors[410] = "the sender stopped the upload, or the link expired"
                animation.enter_context(Bar("waiting", passing=True, calm=True))
            time.sleep(5)
    room["salt"] = b64(salt)
    return auth, open_torrent(master, room), room


def open_torrent(master, room):
    return bdecode(decrypt_meta(master, base64.b64decode(room["salt"]),
                                base64.b64decode(room["encryptedTorrentFile"])))


def torrent_files(info):
    """[(name as a list of parts, encrypted size)] for each file."""
    if b"files" in info:
        return [([safe_part(p) for p in f[b"path"]], f[b"length"]) for f in info[b"files"]]
    return [([safe_part(info[b"name"])], info[b"length"])]


def torrent_note(torrent):
    return Note(torrent.get(b"comment", b"").decode(errors="replace"))


def is_index(files):
    """Whether this is the list of parts of a split file, going by its name."""
    return len(files) == 1 and files[0][0][-1].endswith(".parts.txt")


def room_rows(files, note, room, everything=False):
    """Box rows about what is in a room, up to when it expires."""
    # the note comes first, as a file for those who use a browser
    shown = files[1:] if note.sent and len(files) > 1 else files
    rows = note.rows()
    if is_index(files):
        rows += [("File", files[0][0][-1].removesuffix(".parts.txt")),
                 ("Sent as", "several parts, the size is shown when receiving")]
    else:
        rows += listing([("/".join(parts), human(n)) for parts, n in shown], everything)
    if len(shown) > 1:
        rows.append(("Size", human(sum(n for _, n in files))))
    if room.get("expiresAtTimestampMs"):
        rows.append(("Expires", expiry(room["expiresAtTimestampMs"] / 1000)))
    return rows


def show_info(rid, master):
    """Show what is behind a link. This doesn't use up one of its downloads."""
    try:
        _, torrent, room = open_room(rid, master, wait=False)
        files, note = torrent_files(torrent[b"info"]), torrent_note(torrent)
    except InvalidTag:
        sys.exit("wh: couldn't decrypt this, is the link complete?")
    except (KeyError, TypeError, ValueError, IndexError) as e:
        sys.exit(f"wh: this is damaged or in an unknown format: {e}")
    note.ask(files[-1][0][-1].removesuffix(".parts.txt"), [])
    rows = room_rows(files, note, room, everything=True)
    if isinstance(room.get("remainingDownloads"), int):
        rows.append(("Downloads", f"{room['remainingDownloads']} left"))
    if room["cloudState"] != "uploaded":
        rows.append(("Status", "still uploading"))
    box("Behind this link", rows, room_link(rid, master))


def lock_file(path):
    """The open file if nobody else has it locked, else None. Closing it ends the lock."""
    f = open(path, "ab")
    try:
        if WINDOWS:
            import msvcrt
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    return f


class Partial:
    """The folder where a download is kept until everything has arrived, next to where the files
    will go. If it breaks off, this has what is needed to continue:
      room.json          which download this is, and when it expires
      <room>.json        what is in a room, and the permission to download it
      <room>.salts       the salts of the files from it so far, 16 bytes each
      0, 1, 2...         the files so far, decrypted
      index.txt, joined  the list of parts of a split file, and the file itself so far
      got                everything that was sent, once it has all arrived"""
    ENDING = ".wh-partial"
    KEEP = 10e6  # less than this isn't worth keeping

    def __init__(self, here, rid):
        """Find what an earlier try left for this room. Others are removed once the link has
        expired, as nobody can continue them."""
        self.here, self.rid, self.path, self.lock = here, rid, None, None
        for name in os.listdir(here):
            path = os.path.join(here, name)
            try:
                if not name.endswith(self.ENDING) or os.path.islink(path):
                    continue
                with open(os.path.join(path, "room.json"), encoding="utf-8") as f:
                    about = json.load(f)
                old, ours = about["expires"] < time.time(), about["room"] == rid and not self.path
                lock = lock_file(os.path.join(path, "lock")) if old or ours else None
            except (OSError, ValueError, KeyError, TypeError):
                continue  # not made by wh
            if lock and ours:
                self.path, self.lock = path, lock
            elif lock:
                detail(f"removing {name}, its link has expired")
                lock.close()
                shutil.rmtree(path, ignore_errors=True)

    def create(self, name, expires):
        if self.path:
            return
        name = name.encode(errors="replace")[:200].decode(errors="ignore")  # 255 is the most
        self.path, n = os.path.join(self.here, name + self.ENDING), 1
        while os.path.lexists(self.path):
            self.path, n = os.path.join(self.here, f"{name} ({n}){self.ENDING}"), n + 1
        os.mkdir(self.path, 0o700)
        self.lock = lock_file(self.file("lock"))
        self.write("room.json", {"room": self.rid, "expires": expires})

    def file(self, *name):
        return os.path.join(self.path, *name)

    def write(self, name, data):
        with open(self.file(name + ".new"), "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(self.file(name + ".new"), self.file(name))

    def read(self, name):
        try:
            with open(self.file(name), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError, TypeError):  # TypeError: there is no folder yet
            return None

    def size(self):
        return sum(os.lstat(os.path.join(folder, f)).st_size
                   for folder, _, files in os.walk(self.path) for f in files)

    def remove(self):
        if self.path:
            if self.lock:
                self.lock.close()
            shutil.rmtree(self.path, ignore_errors=True)
            self.path = None

    def leave(self, ask_first):
        """After a download that didn't finish: keep this or remove it."""
        if not self.path:
            return
        size = self.size()
        keep = size >= self.KEEP
        if keep and ask_first and sys.stdin and sys.stdin.isatty():
            try:
                keep = Screen.prompt(f"keep the {human(size)} so far, to continue later? [y/N] "
                                     ).strip().lower() in ("y", "yes")
            except EOFError:
                pass  # the terminal was closed
            except KeyboardInterrupt:
                keep = False
        if not keep:
            return self.remove()
        if self.lock:
            self.lock.close()
        name = safe_part(os.fsencode(os.path.basename(self.path)))
        warn(f"kept {human(size)} in {name}\n  To continue, run the same command again. To give up, "
             "delete that folder.")


class Download:
    """Getting the files in a room. With store, a Partial, what has arrived is remembered."""

    def __init__(self, rid, master, store=None):
        self.rid, self.master, self.store = rid, master, store
        self.auth = self.permission = None
        self.renewing, self.renewed = threading.Lock(), False
        self.room = store and store.read(f"{rid}.json")
        if self.room:
            torrent, self.permission = open_torrent(master, self.room), self.room["permission"]
        else:
            self.auth, torrent, self.room = open_room(rid, master)
        info = torrent[b"info"]
        self.name, self.note, self.files = info[b"name"], torrent_note(torrent), torrent_files(info)
        self.total = sum(n for _, n in self.files)
        self.plen, self.hashes = info[b"piece length"], info[b"pieces"]
        self.count = math.ceil(self.total / self.plen)
        if len(self.hashes) != self.count * 20:
            raise ValueError("piece list doesn't match the file sizes")
        self.have = 0  # how many bytes of the encrypted files are here and right
        self.salts = []

    def expires(self):
        return (self.room.get("expiresAtTimestampMs") or 0) / 1000 or time.time() + EXPIRE[24]

    def matches(self, i, data):
        return hashlib.sha1(data).digest() == self.hashes[i * 20:i * 20 + 20]

    def again(self, target):
        """Encrypt what is here again, which gives the same bytes as before."""
        for i, (salt, (_, n)) in enumerate(zip(self.salts, self.files)):
            aes, nonce = ece_keys(self.master, salt)
            yield salt + struct.pack(">IB", RS, 0)
            left = plain_size(n)
            with target(i) as (f, start):
                f.seek(start)
                for seq in range(math.ceil(left / REC_DATA)):
                    data = f.read(min(REC_DATA, left))
                    if len(data) < min(REC_DATA, left):
                        return
                    left -= len(data)
                    yield aes.encrypt(nonce(seq), data + (b"\x01" if left else b"\x02"), None)

    def check(self, target):
        """Find out how much an earlier try got. target(i) opens file i, and gives it with the
        position where it starts."""
        try:
            with open(self.store.file(f"{self.rid}.salts"), "rb") as f:
                salts = f.read()
        except FileNotFoundError:
            return
        self.salts = [salts[i:i + 16] for i in range(0, len(salts) - 15, 16)]
        with Bar("checking what is here", passing=True) as bar:
            for i, data in enumerate(pieces(self.again(target), self.plen)):
                if len(data) < min(self.plen, self.total - self.have) or not self.matches(i, data):
                    break
                self.have += len(data)
                bar.add(len(data))

    def check_space(self, folder):
        # before authorize(), which uses up one of the link's downloads
        if self.total - self.have > shutil.disk_usage(folder).free:
            sys.exit(f"wh: not enough disk space here for {human(self.total - self.have)}")

    def authorize(self):
        if not self.auth:
            self.auth = open_room(self.rid, self.master)[0]
        self.permission = request(f"{API}/room/{self.rid}/b2/auth-download", "POST",
                                  headers=self.auth, errors={410: USED_UP})
        if self.store:
            self.store.write(f"{self.rid}.json", {"permission": self.permission, **{
                key: self.room.get(key)
                for key in ("salt", "encryptedTorrentFile", "expiresAtTimestampMs")}})

    def get(self, i, piece):
        for _ in range(4):
            permission = self.permission
            try:
                data = request(f"{permission['downloadUrl']}/file/{BUCKET}/{self.rid}/{i}", raw=True,
                               retries=7, progress=piece,
                               headers={"Authorization": permission["authorizationToken"]})
            except RequestFailed as e:
                if e.status not in (401, 403, 404):
                    raise
                with self.renewing:  # the permission doesn't last forever
                    if self.permission is permission:
                        if self.renewed:
                            raise
                        self.renewed = True
                        self.authorize()
                continue
            if self.matches(i, data):
                return data
            detail(f"piece {i} is damaged")
        raise ValueError(f"piece {i} is damaged")

    def run(self, target, unlocked=False):
        """Download everything from self.have on. target is as for check()."""
        if self.have >= self.total:
            return
        # go on at the last record that begins in what is here
        at = number = 0
        while self.have >= at + self.files[number][1]:
            at += self.files[number][1]
            number += 1
        seq = max(self.have - at - HEADER_LEN, 0) // RS
        begin = at + HEADER_LEN + seq * RS if seq else at
        following = begin // self.plen
        if not self.permission:
            self.authorize()
            self.renewed = True  # only one from an earlier try can be too old
        detail(f"{plural(self.count - following, 'piece')} of up to {human(self.plen)}")
        marks = piece_marks([(file_mark(parts[-1], unlocked), n) for parts, n in self.files],
                            self.plen)
        buf, batch = bytearray(), []

        def read(n):
            nonlocal following
            while len(buf) < n:
                while following < self.count and len(batch) < PARALLEL * 2:  # keep memory bounded
                    piece = bar.piece(marks[following],
                                      min(self.plen, self.total - following * self.plen))
                    batch.append(pool.submit(self.get, following, piece))
                    following += 1
                if not batch:
                    raise ValueError("file is cut short")
                data = result(batch.pop(0))
                bar.add(len(data))
                buf.extend(data)
            out = bytes(buf[:n])
            del buf[:n]
            return out

        with Bar("downloading", self.total - following * self.plen, files=True) as bar, \
                workers() as pool, \
                open(self.store.file(f"{self.rid}.salts"), "ab", buffering=0) if self.store \
                else contextlib.nullcontext() as salts:
            read(begin - following * self.plen)
            if salts:
                salts.truncate((number + bool(seq)) * 16)
            for i in range(number, len(self.files)):
                salt = self.salts[i] if seq else ece_salt(read(HEADER_LEN))
                if salts and not seq:
                    salts.write(salt)
                with target(i) as (f, start):
                    if self.store:
                        f.seek(start + seq * REC_DATA)
                        f.truncate()  # drop what is left of a record
                    ece_decrypt(read, self.files[i][1], self.master, salt, f, seq)
                seq = 0


def download(rid, master, store, raw=False, passwords=None):
    """Download and decrypt everything in the room into the folder "got" in store. Returns the
    sender's Note. Its file is only kept if raw or still locked. A password asked for it is added
    to passwords."""
    d = Download(rid, master, store)
    files, note = d.files, d.note
    shown = files[1:] if note.sent and len(files) > 1 else files
    tops = {parts[0] for parts, _ in shown}
    name = tops.pop() if len(tops) == 1 else "wormhole"
    store.create(name.removesuffix(".parts.txt") if is_index(files) else name, d.expires())
    got = store.file("got")

    @contextlib.contextmanager
    def target(i):
        path = store.file(str(i))
        with open(path, "r+b" if os.path.exists(path) else "w+b") as f:
            yield f, 0

    complete = os.path.isdir(got)
    if not complete:
        d.check(target)
        d.check_space(store.path)
    if not raw:
        # now, because the note may matter before downloading, and it is needed later anyway
        note.ask(files[-1][0][-1].removesuffix(".parts.txt"), passwords)
    if is_index(files):
        step("getting the list of parts…")
    else:
        rows = room_rows(files, note, d.room)
        left = d.room.get("remainingDownloads")
        if isinstance(left, int):
            rows.append(("Downloads", f"{max(left - 1, 0)} left after this one"))
        box("Receiving", rows, room_link(rid, master))
    if complete or d.have:
        step("everything has been downloaded already" if complete or d.have >= d.total else
             f"continuing, {human(d.have)} of {human(d.total)} is already here")
    if not complete:
        d.run(target, bool(passwords))
        ready = tempfile.mkdtemp(dir=store.path)
        for i, (parts, _) in enumerate(files):
            within = os.path.join(ready, *parts[:-1])
            os.makedirs(within, exist_ok=True)
            # several files can have the same name, or get it by leaving out odd characters
            os.rename(store.file(str(i)), os.path.join(within, free_name(parts[-1], within)))
        os.rename(ready, got)
    if note.sent and len(files) > 1 and not raw:
        path = os.path.join(got, *files[0][0])
        if os.path.isfile(path) and os.path.getsize(path) < 6000:
            with open(path, "rb") as f:
                same = f.read() == note_file(note.sent)
            if same and note.locked:
                note.path = path
            elif same:
                os.remove(path)  # it has been shown
    return note


def gpg_kind(path):
    """"password", "key" or None, going by the first OpenPGP packet."""
    with open(path, "rb") as f:
        head = f.read(27)
    if head == b"-----BEGIN PGP MESSAGE-----":
        if not shutil.which("gpg"):
            return "password"  # decrypt() explains that gpg is missing
        with open(path, "rb") as f:
            head = subprocess.run(["gpg", "--batch", "--quiet", "--dearmor"], stdin=f,
                                  capture_output=True).stdout[:1]
    elif not GPG_NAME.search(path):
        return None
    if not head or not head[0] & 0x80:
        return None
    tag = head[0] & 0x3F if head[0] & 0x40 else head[0] >> 2 & 0x0F
    return {3: "password", 1: "key"}.get(tag)


def decrypt(path, target, kind, passwords):
    """Decrypt a gpg file to target. False if that didn't work out. The passwords are tried
    before asking, and the right one is added."""
    name = os.path.basename(path)
    if not shutil.which("gpg"):
        warn("install gpg to decrypt this")
        return False
    cmd = ["gpg", "--quiet", "--yes", "--output", target]
    if kind == "key":  # encrypted to someone's key: gpg asks for whatever it needs
        with Screen.paused():
            return subprocess.run(cmd + ["--decrypt", path]).returncode == 0
    known = list(passwords)
    while True:
        asked = not known
        if asked:
            Screen.stage(LOCK_MARK)
        try:
            pw = known.pop() if known else Screen.prompt(
                f"password for {name} (empty to skip): ", hidden=True)
        except (EOFError, KeyboardInterrupt):
            return False
        if not pw:
            return False
        step("decrypting…")
        with Bar("decrypting", passing=True, boxed=True):
            res = subprocess.run(cmd + GPG_PASSWORD + ["--decrypt", path],
                                 input=pw.encode() + b"\n", capture_output=True)
        if res.returncode == 0:
            if asked:
                passwords.append(pw)
            Screen.stage(file_mark(target))  # without the lock
            return True
        err = res.stderr.decode(errors="replace").strip()
        if asked or "Bad session key" not in err:
            warn("wrong password, try again" if "Bad session key" in err else err)
            Screen.shake()


TAR_ERRORS = (tarfile.TarError, OSError, EOFError, ValueError, zlib.error)


def untar(path, folder):
    """Unpack a tar into folder, never outside it. False if that didn't work out."""
    if GNU_TAR:
        return run_tar(["tar", "-xvf" if VERBOSE else "-xf", path, "-C", folder,
                        "--no-same-owner", "--no-same-permissions"])
    if not hasattr(tarfile, "data_filter"):
        warn("unpacking tars safely needs a newer Python")
        return False

    def check(member, dest):
        detail_path(member.name)
        if member.isfile():
            Screen.stage(ARCHIVE_MARK, [file_mark(member.name)], more=True)
        try:
            return tarfile.data_filter(member, dest)
        except (tarfile.AbsoluteLinkError, tarfile.LinkOutsideDestinationError,
                tarfile.SpecialFileError) as e:
            warn(f"leaving out {safe_part(os.fsencode(member.name))}: {type(e).__name__}")
            return None

    try:
        with tarfile.open(path) as t:
            t.extractall(folder, filter=check)
        return True
    except TAR_ERRORS as e:
        warn(e)
        return False


def is_tar(path):
    """Whether tar can read it and finds something inside (compression is detected). That is
    shown then, as it is about to be unpacked."""
    if not GNU_TAR:
        try:
            with tarfile.open(path) as t:
                return t.next() is not None
        except TAR_ERRORS:
            return False
    res = subprocess.run(["tar", "-tf", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    if res.returncode == 0 and res.stdout:
        Screen.stage(ARCHIVE_MARK, name_marks(res.stdout.decode(errors="replace").splitlines()),
                     more=True)
        return True
    return False


def is_zip(path, encrypted):
    """Going by the name too, because documents and apps are often zips inside."""
    ext = os.path.splitext(path)[1].lower()
    return (ext == ".zip" or encrypted and not ext) and zipfile.is_zipfile(path)


def unzip(path, folder):
    """Unpack a zip into folder. False if that didn't work out."""
    try:
        with zipfile.ZipFile(path) as z:
            items = z.infolist()
            if any(i.flag_bits & 1 for i in items):
                warn("this zip has its own password, which wh can't open")
                return False
            if sum(i.file_size for i in items) > shutil.disk_usage(folder).free:
                warn("not enough disk space to unpack this")
                return False
            Screen.stage(ARCHIVE_MARK, name_marks([i.filename for i in items]), more=True)
            for i in items:
                # extract() keeps everything inside folder, but drops these two
                detail_path(i.filename)
                out = z.extract(i, folder)
                mode = i.external_attr >> 16
                if not i.is_dir():
                    if mode & 0o111 and not stat.S_ISLNK(mode):
                        os.chmod(out, os.stat(out).st_mode | mode & 0o111)
                    try:
                        when = time.mktime((*i.date_time, 0, 0, -1))
                        os.utime(out, (when, when))
                    except (ValueError, OverflowError):
                        pass  # nonsense date
        return True
    except (zipfile.BadZipFile, NotImplementedError, OSError, ValueError, EOFError,
            RuntimeError, zlib.error) as e:
        warn(e)
        return False


def unpack(path, tmp, passwords):
    """Decrypt and untar or unzip path as far as possible. Returns the paths to keep."""
    encrypted = False
    if file_mark(path, bool(passwords)) == ARCHIVE_MARK:
        Screen.stage(ARCHIVE_MARK)
    kind = gpg_kind(path)
    if kind:
        name = GPG_NAME.sub("", os.path.basename(path)) or "decrypted"
        target = os.path.join(tempfile.mkdtemp(dir=tmp), name)
        if not decrypt(path, target, kind, passwords):
            warn("not decrypted, keeping the encrypted file")
            Screen.stage(None)
            return [path]
        path, encrypted = target, True
    # an encrypted file may have lost its .tar name, so there the contents decide
    if (encrypted or TAR_NAME.search(path)) and is_tar(path):
        step(f"unpacking {os.path.basename(path)}…")
        folder = tempfile.mkdtemp(dir=tmp)
        with Bar("unpacking", passing=True, boxed=True):
            unpacked = untar(path, folder)
        os.chmod(folder, 0o700)  # a "." entry in the tar can change this
        if unpacked:
            return [os.path.join(folder, n) for n in sorted(os.listdir(folder))]
        warn("unpacking failed, keeping the tar")
    elif is_zip(path, encrypted):
        step(f"unpacking {os.path.basename(path)}…")
        folder = tempfile.mkdtemp(dir=tmp)
        with Bar("unpacking", passing=True, boxed=True):
            unpacked = unzip(path, folder)
        if unpacked:
            return [os.path.join(folder, n) for n in sorted(os.listdir(folder))]
        warn("not unpacked, keeping the zip")
    elif TAR_NAME.search(path) or path.lower().endswith(".zip"):
        warn(f"{os.path.basename(path)} can't be unpacked, keeping it as it is")
    return [path]


def free_name(name, folder, is_dir=False):
    """name, or "name (1)" and so on if folder already has something called that."""
    m = TAR_NAME.search(name)  # so a second a.tar.gz becomes "a (1).tar.gz"
    stem, ext = (name[:m.start()], m[0]) if m else os.path.splitext(name)
    if is_dir:
        stem, ext = name, ""
    n = 1
    while os.path.lexists(os.path.join(folder, name)):
        name = f"{stem} ({n}){ext}"
        n += 1
    return name


def place(path, folder):
    """Move path into folder, never overwriting. Returns the name it got."""
    name = free_name(os.path.basename(path), folder, os.path.isdir(path))
    target = os.path.join(folder, name)
    if os.path.isdir(path) and not os.path.islink(path):
        mode = os.stat(path).st_mode & 0o7777
        os.chmod(path, mode | 0o700)  # moving a read-only folder isn't allowed
        os.rename(path, target)
        os.chmod(target, mode)
    else:
        os.rename(path, target)
    return name


def join_parts(index, store, link, note, passwords):
    """Download the parts listed in index into one file in store. Returns its path."""
    name, parts = index
    os.makedirs(store.file("joined"), exist_ok=True)
    path = store.file("joined", name)
    total = sum(n for n, _ in parts)
    with open(path, "r+b" if os.path.exists(path) else "w+b") as f:
        have = f.seek(0, os.SEEK_END)
        if total - have > shutil.disk_usage(store.path).free:
            sys.exit(f"wh: not enough disk space here for {human(total - have)}")
        box("Receiving", parts_rows(index, note), link)
        end = 0
        for i, (n, link) in enumerate(parts, 1):
            start, end = end, end + n
            if have >= end:
                done(f"part {i} of {len(parts)}: already here")
                continue
            d = Download(*link, store)
            only_file(d)

            def target(_):
                return contextlib.nullcontext((f, start))

            d.check(target)
            step(f"part {i} of {len(parts)} ({human(n)})"
                 + (f", {human(d.have)} is already here" if d.have else ""))
            d.run(target, bool(passwords))
            if f.seek(0, os.SEEK_END) != end:
                raise ValueError(f"part {i} has the wrong size")
            f.flush()
    return path


def only_file(d):
    if len(d.files) != 1:
        raise ValueError("expected a single file")


def parts_rows(index, note):
    name, parts = index
    return note.rows() + [("File", f"{name}  ({human(sum(n for n, _ in parts))})"),
                          ("Parts", str(len(parts)))]


@contextlib.contextmanager
def download_errors():
    try:
        yield
    except InvalidTag:
        sys.exit("wh: couldn't decrypt the download, is the link complete?")
    except (KeyError, TypeError, ValueError, IndexError) as e:
        sys.exit(f"wh: the download is damaged or in an unknown format: {e}")


def receive(rid, master, raw=False, into=None):
    """Receive into the folder into, or the current one."""
    here = os.path.realpath(into or ".")
    passwords = []  # the right ones so far
    store = None

    def finish(path, tmp, keep_as_is):
        for p in [path] if keep_as_is else unpack(path, tmp, passwords):
            name = os.path.join(into or "", safe_part(os.fsencode(place(p, here))))
            if sys.stdout.isatty() and sys.stderr.isatty():
                done(f"saved {style(name, BOLD)}")
            else:
                print(f"saved {name}", flush=True)

    try:
        store = Partial(here, rid)
        with download_errors():
            saved_index = store.path and store.file("index.txt")
            index = parse_index(saved_index) if saved_index and os.path.exists(saved_index) \
                else None
            note = Note("")
            if not index:
                note = download(rid, master, store, raw, passwords)
                got = store.file("got")
                names = os.listdir(got)
                only = os.path.join(got, names[0]) if len(names) == 1 else None
                if only and os.path.isfile(only):
                    index = parse_index(only)
                if index:
                    os.replace(only, store.file("index.txt"))
            if index:
                joined = join_parts(index, store, room_link(rid, master), note, passwords)
        # next to where the files will go, so finished ones only need to be renamed
        with tempfile.TemporaryDirectory(dir=store.path) as tmp:
            if index:
                finish(joined, tmp, raw)
            else:
                for name in sorted(os.listdir(got)):
                    path = os.path.join(got, name)
                    if path != note.path:
                        finish(path, tmp, raw or os.path.isdir(path))
            if note.path:  # the password was skipped at first
                if any(map(note.unlock, passwords)):
                    box("Note", note.rows())
                else:
                    finish(note.path, tmp, True)
        store.remove()
    except OSError as e:
        sys.exit(f"wh: {e}")
    except KeyboardInterrupt:
        store and store.leave(ask_first=True)
        store = None
        sys.exit("wh: cancelled")
    finally:
        if store:
            store.leave(ask_first=False)


def receive_to(out, rid, master, raw=False):
    """Write the one file behind a link to out, a pipe. Nothing is unpacked, but gpg files are
    decrypted unless raw."""
    passwords = []
    try:
        with download_errors(), tempfile.TemporaryDirectory(prefix="wh-", dir=on_disk()) as tmp:
            d = Download(rid, master)
            note = d.note
            # the note comes first, as a file for those who use a browser
            first = 1 if note.sent and len(d.files) > 1 else 0
            if len(d.files) - first != 1:
                sys.exit(f"wh: there are {plural(len(d.files) - first, 'file')} behind this link, "
                         "and -o - can only write one. Use -d to save them")
            d.have = sum(n for _, n in d.files[:first])
            name, index = d.files[first][0][-1], None
            if not raw:
                note.ask(name.removesuffix(".parts.txt"), passwords)
            if is_index(d.files):
                step("getting the list of parts…")
                path = os.path.join(tmp, "index")
                with open(path, "wb") as f:
                    d.run(lambda _: contextlib.nullcontext((f, 0)))
                index = parse_index(path)
                if not index:
                    with open(path, "rb") as f:  # it only has the same kind of name
                        shutil.copyfileobj(f, out)
                        return out.flush()
                name = index[0]
                downloads = [Download(*link) for _, link in index[1]]
                for part in downloads:
                    only_file(part)
                box("Receiving", parts_rows(index, note), room_link(rid, master))
            else:
                downloads = [d]
                box("Receiving", room_rows(d.files, note, d.room), room_link(rid, master))
            locked = not raw and GPG_NAME.search(name)
            path = os.path.join(tmp, safe_part(name.encode(errors="replace")))
            if locked:
                if sum(part.total for part in downloads) * 2 > shutil.disk_usage(tmp).free:
                    sys.exit(f"wh: not enough disk space in {tmp} to decrypt this")
            with open(path, "wb") if locked else contextlib.nullcontext(out) as f:
                for i, part in enumerate(downloads, 1):
                    if index:
                        step(f"part {i} of {len(downloads)} ({human(index[1][i - 1][0])})")
                    part.run(lambda _: contextlib.nullcontext((f, 0)), bool(passwords))
            if locked:
                kind = gpg_kind(path)
                if kind:
                    # checked as a whole before any of it is passed on
                    target = os.path.join(tmp, "decrypted")
                    if not decrypt(path, target, kind, passwords):
                        sys.exit("wh: not decrypted, nothing written. Use --raw to get the "
                                 "encrypted file")
                    os.remove(path)
                    path = target
                with open(path, "rb") as f:
                    shutil.copyfileobj(f, out, 1 << 20)
            out.flush()
    except OSError as e:
        # on Windows a closed pipe is an invalid argument
        if isinstance(e, BrokenPipeError) or WINDOWS and e.errno == errno.EINVAL:
            sys.exit("")  # what reads it has had enough, like head
        sys.exit(f"wh: {e}")


# ---------- packing ----------

# gpg reads the password from stdin, up to the first newline, so it never shows up in the
# process list. When encrypting, the data follows it.
GPG_PASSWORD = ["--batch", "--no-symkey-cache", "--pinentry-mode", "loopback",
                "--passphrase-fd", "0"]
GPG_ENCRYPT = ["--cipher-algo", "AES256", "--s2k-digest-algo", "SHA512", "--s2k-count", "65011712",
               "--compress-algo", "none", "--symmetric"]


def on_disk():
    """Where to put temporary files, as tempfile wants it. /tmp is often kept in memory, which is
    no place for a big tar."""
    return "/var/tmp" if "TMPDIR" not in os.environ and os.access("/var/tmp", os.W_OK) else None


def check_name(name):
    if name in ("", ".", "..") or "/" in name or not name.isprintable():
        sys.exit("wh: --name must be a plain, non-empty file name")
    return name


def archive_name(name, ext):
    """Turn a user-supplied name into <name><ext>."""
    for old in (".tar.gz", ".tgz", ".tar", ".zip"):
        if name.lower().endswith(old):
            name = name[:-len(old)]
            break
    return check_name(name) + ext


def resolve_sources(paths):
    """Real paths, without repeats. Items sit at the top level of the archive, so names must differ."""
    by_name = {}
    for p in paths:
        src = os.path.realpath(p)
        if not os.path.exists(src):
            sys.exit(f"wh: no such file or folder: {p}")
        other = by_name.setdefault(os.path.basename(src), src)
        if other != src:
            sys.exit(f"wh: two items have the same name and would overwrite each other "
                     f"when unpacked:\n  {other}\n  {src}")
    return list(by_name.values())


def ask_password():
    if not shutil.which("gpg"):
        sys.exit("wh: --password needs gpg")
    try:
        pw = Screen.prompt("password: ", hidden=True)
        if not pw:
            sys.exit("wh: empty password")
        if Screen.prompt("repeat password: ", hidden=True) != pw:
            sys.exit("wh: passwords don't match")
    except (EOFError, KeyboardInterrupt):
        sys.exit("wh: cancelled")
    return pw


def exclusion(name, is_dir):
    """The pattern given with -x that matches name, which starts with the folder being sent."""
    within = name.partition("/")[2]
    for given in EXCLUDE:
        if given.endswith("/") and not is_dir:
            continue
        pattern = given.removeprefix("./").rstrip("/")
        # with a folder in it, it can begin at the folder being sent or inside it
        names = (name, within) if "/" in pattern else (name.rpartition("/")[2],)
        if any(fnmatch.fnmatch(n, pattern.removeprefix("/")) for n in names):
            return given
    return None


def reason(path, src, is_dir):
    """Why path, in the folder src that is being sent, is left out: "-x PATTERN", "--gitignore",
    or None if it isn't."""
    pattern = exclusion(os.path.relpath(path, os.path.dirname(src)).replace(os.sep, "/"), is_dir)
    if pattern is not None:
        return f"-x {shlex.quote(pattern)}"
    if GITIGNORE and path not in git_files(src):
        return "--gitignore"
    return None


@functools.cache
def git_files(top):
    """The paths in the folder top that git doesn't ignore, with the folders they are in."""
    if not shutil.which("git"):
        sys.exit("wh: --gitignore needs git")
    res = subprocess.run(["git", "-C", top, "ls-files", "-z", "--cached", "--others",
                          "--exclude-standard"], capture_output=True)
    if res.returncode:
        sys.exit(f"wh: git can't list the files in {top}:\n"
                 + res.stderr.decode(errors="replace").strip())
    kept = set()
    for name in res.stdout.split(b"\0"):
        path = os.path.normpath(os.path.join(top, os.fsdecode(name)))
        if path != top and os.path.isdir(path) and not os.path.islink(path) \
                and os.path.lexists(os.path.join(path, ".git")):
            kept |= git_files(path)  # another repository in this one
        while path != top and path not in kept:
            kept.add(path)
            path = os.path.dirname(path)
    return kept


def tree(src, onerror=None):
    """os.walk(src), without what -x and --gitignore leave out."""
    def keep(path, is_dir):
        return not reason(path, src, is_dir)

    for folder, dirs, files in os.walk(src, onerror=onerror):
        if EXCLUDE or GITIGNORE:
            paths = [(n, os.path.join(folder, n)) for n in dirs]
            dirs[:] = [n for n, path in paths if keep(path, not os.path.islink(path))]
            files = [n for n in files if keep(os.path.join(folder, n), False)]
        yield folder, dirs, files


def files_in(path):
    """(how many files, their size) in the folder path, all of them."""
    count = size = 0
    for folder, _, files in os.walk(path):
        for f in files:
            count += 1
            try:
                size += os.lstat(os.path.join(folder, f)).st_size
            except OSError:
                pass  # gone already
    return count, size


def left_out(sources):
    """{reason: [(name, files, size)]} for what -x and --gitignore leave out of sources. A folder
    is named once, with a / at the end, and the files in it are counted."""
    found = {}
    for src in sources:
        if not os.path.isdir(src):
            continue
        for folder, dirs, files in os.walk(src):
            dirs.sort()
            skipped = set()
            for n, is_dir in [(n, not os.path.islink(os.path.join(folder, n))) for n in dirs] \
                    + [(n, False) for n in sorted(files)]:
                path = os.path.join(folder, n)
                why = reason(path, src, is_dir)
                if not why:
                    continue
                if is_dir:
                    skipped.add(n)
                    count, size = files_in(path)
                else:
                    try:
                        count, size = 1, os.lstat(path).st_size
                    except OSError:
                        continue  # gone already
                name = os.path.relpath(path, os.path.dirname(src)).replace(os.sep, "/") \
                    + ("/" if is_dir else "")
                found.setdefault(why, []).append((name, count, size))
            dirs[:] = [n for n in dirs if n not in skipped]
    return found


def show_left_out(sources):
    """Say what -x and --gitignore leave out, before anything is sent. A pattern that leaves
    nothing out may have a typo in it, so then ask first. The (files, size) left out."""
    found = left_out(sources)
    reasons = [f"-x {shlex.quote(p)}" for p in dict.fromkeys(EXCLUDE)]
    total = [0, 0]
    for why in reasons + ["--gitignore"] * GITIGNORE:
        items = found.get(why)
        if not items:
            if why == "--gitignore":
                step("--gitignore: git ignores nothing in there")
            continue
        count, size = sum(i[1] for i in items), sum(i[2] for i in items)
        total[0] += count
        total[1] += size
        names = [shown_path(name) for name, _, _ in items]
        if len(items) == 1:
            what = f"{names[0]}  ({plural(count, 'file')}, {human(size)})" \
                if names[0].endswith("/") else f"{names[0]}  ({human(size)})"
        else:
            what = f"{plural(count, 'file')} ({human(size)}): " + ", ".join(names[:3]) \
                + (f" and {len(names) - 3:,} more" if len(names) > 3 and not VERBOSE else "")
        step(f"{why} leaves out {what}")
        if VERBOSE and len(names) > 3:
            for name in names[3:]:
                detail(f"left out {name}")
    missed = [why for why in reasons if why not in found]
    if missed:
        warn(f"{' and '.join(missed)} {'leaves' if len(missed) == 1 else 'leave'} nothing out. "
             "Check the spelling, or what you meant may be sent")
        if not sys.stdin.isatty():
            sys.exit("wh: nothing uploaded. Correct it, or leave it out")
        if ask("send anyway? [y/N] ").lower() not in ("y", "yes"):
            sys.exit("wh: cancelled, nothing uploaded")
    return tuple(total)


# names of files that often hold passwords, tokens or keys, matched without regard to case
SECRETS = [".env", ".env.*", ".envrc", ".netrc", "_netrc", ".npmrc", ".pypirc", ".pgpass",
           ".git-credentials", ".htpasswd", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
           "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore", "*.kdbx", "*.tfstate",
           "*.tfstate.backup", "*.tfvars", "credentials.json", "secrets.json", "secrets.yml",
           "secrets.yaml", ".aws/credentials", ".kube/config", ".docker/config.json"]
NOT_SECRET = re.compile(r"\.env\.(example|sample|template|dist|defaults?)", re.I)


def secret_pattern(name):
    """The pattern in SECRETS that name, with the folders it is in, matches, or None."""
    lower = name.lower()
    if NOT_SECRET.fullmatch(lower.rpartition("/")[2]):
        return None
    for pattern in SECRETS:
        if fnmatch.fnmatchcase(lower if "/" in pattern else lower.rpartition("/")[2], pattern) \
                or "/" in pattern and lower.endswith("/" + pattern):
            return pattern
    return None


def warn_secrets(sources):
    """Warn about files in the folders being sent that look like they hold passwords or keys.
    Files named on the command line are meant to be sent, so they aren't checked."""
    found = []  # (name, what -x would leave it out with)
    for src in sources:
        if not os.path.isdir(src):
            continue
        parent = os.path.dirname(src)
        for folder, dirs, files in tree(src):
            dirs.sort()
            for f in sorted(files):
                name = os.path.relpath(os.path.join(folder, f), parent).replace(os.sep, "/")
                pattern = secret_pattern(name)
                if pattern:
                    within = name.partition("/")[2]
                    found.append((name, pattern if "*" in pattern else
                                  within if "/" in pattern else f))
    if not found:
        return
    names = [shown_path(name) for name, _ in found]
    shown = ", ".join(names[:3]) + (f" and {len(names) - 3:,} more"
                                    if len(names) > 3 and not VERBOSE else "")
    options = " ".join(f"-x {shlex.quote(x)}" for x in dict.fromkeys(x for _, x in found))
    warn(("this may hold" if len(found) == 1 else "these may hold")
         + f" passwords or keys: {shown}")
    if VERBOSE and len(names) > 3:
        for name in names[3:]:
            detail(f"may hold secrets: {name}")
    log(f"  to send without {'it' if len(found) == 1 else 'them'}, stop with Ctrl-C and add:  "
        f"{options}")


def everything(src):
    """(path, name with folders) of src and all that is in it."""
    def fail(e):
        raise e

    parent = os.path.dirname(src)
    yield src, os.path.relpath(src, parent)
    if os.path.isdir(src):
        for folder, dirs, files in tree(src, fail):
            for n in sorted(dirs + files):
                path = os.path.join(folder, n)
                yield path, os.path.relpath(path, parent)


def walk(sources):
    """Everything in sources that a zip can have. Links are replaced by the file they point to,
    because not every system has them."""
    for src in sources:
        top = os.path.realpath(src)
        for path, name in everything(src):
            if os.path.isfile(path) and os.path.islink(path) and os.path.isdir(src):
                target = os.path.realpath(path)
                try:
                    inside = os.path.commonpath([target, top]) == top
                except ValueError:  # on another drive
                    inside = False
                if not inside:  # it could be anything, like a key
                    warn(f"{shown_path(name.replace(os.sep, '/'))} is a link to "
                         f"{shown_path(target.replace(os.sep, '/'))}, outside what you are sending. "
                         "That file is sent in its place")
            if os.path.isfile(path) or os.path.isdir(path) and not os.path.islink(path):
                yield path, name.replace(os.sep, "/")
            else:
                warn(f"leaving out {safe_part(os.fsencode(os.path.basename(path)))}: "
                     "this kind of file or link can only be sent in a tar")


def write_zip(sources, out):
    """Zip sources into the path or pipe out."""
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, strict_timestamps=False) as z:
        for path, name in walk(sources):
            detail_path(name)
            # zips only have Unicode names, so bytes that aren't become %FF and so on
            z.write(path, re.sub("[\udc80-\udcff]", lambda m: f"%{ord(m[0]) - 0xDC00:02X}", name))


def write_tar(sources, out):
    """tar.gz sources into the path or pipe out, without needing a tar program."""
    def show(member):
        detail_path(member.name)
        return member

    with open(out, "wb") if isinstance(out, str) else contextlib.nullcontext(out) as f, \
            gzip.GzipFile("", "wb", compresslevel=6, fileobj=f) as z, \
            tarfile.open(fileobj=z, mode="w|") as t:
        for src in sources:
            for path, name in everything(src):
                t.add(path, name, recursive=False, filter=show)


def pack(sources, target, password=None, as_zip=False):
    """Write a tar or zip of sources to target, piped through gpg if a password is given."""
    tar = ["tar", "--no-unquote",  # or a backslash in a name means something else
           "-czvf" if VERBOSE else "-czf", "-" if password else target]
    for i, src in enumerate(sources):
        tar += ["-C", os.path.dirname(src)]
        if GNU_TAR and not as_zip and (EXCLUDE or GITIGNORE):
            # tar has its own rules for patterns, so it gets a list of what to pack instead
            names = os.path.join(os.path.dirname(target), f".names{i}")
            with open(names, "wb") as f:
                f.writelines(os.fsencode(name) + b"\0" for _, name in everything(src))
            tar += ["--null", "--verbatim-files-from", "--no-recursion", "-T", names]
        else:  # --add-file also copes with names starting with "-"
            tar.append("--add-file=" + os.path.basename(src))

    def write(out):  # out is a path or a pipe
        if as_zip or not GNU_TAR:
            try:
                (write_zip if as_zip else write_tar)(sources, out)
                return True
            except (OSError, ValueError, tarfile.TarError) as e:
                warn(e)
                return False
        detail(shlex.join(tar))
        return run_tar(tar, out if password else None)

    if not (lock(write, target, password) if password else write(target)):
        sys.exit("wh: packing failed, nothing uploaded")


def lock(write, target, password):
    """Encrypt what write(pipe) writes to target. It goes straight into gpg, so it is never on
    disk unencrypted. True if that and write itself worked."""
    gpg = subprocess.Popen(
        ["gpg", "--quiet", "--yes", *GPG_PASSWORD, "--output", target, *GPG_ENCRYPT],
        stdin=subprocess.PIPE, stderr=subprocess.PIPE)
    packed = False
    try:
        gpg.stdin.write(password.encode() + b"\n")
        gpg.stdin.flush()
        packed = write(gpg.stdin)
        gpg.stdin.close()
    except OSError:
        packed = False  # gpg stopped early
    said = gpg.stderr.read()
    if said:
        log(said.decode(errors="replace").rstrip())
    return gpg.wait() == 0 and packed


def take_stdin():
    """What is piped in, as (the first of it, a file with the rest). From then on the keyboard
    is stdin, for questions and keys."""
    piped = open(os.dup(0), "rb", buffering=0)
    # this waits, so the program before the pipe can still ask for a password or so
    start = piped.read(1 << 16)
    if not start:
        sys.exit("wh: nothing was piped in, nothing uploaded")
    try:
        keyboard = os.open("CONIN$" if WINDOWS else "/dev/tty", os.O_RDWR)
    except OSError:  # no terminal, for example in a cron job
        keyboard = os.open(os.devnull, os.O_RDONLY)
    os.dup2(keyboard, 0)
    os.close(keyboard)
    return start, piped


def is_text(start):
    """Going by the start of a file."""
    try:
        return "\0" not in codecs.getincrementaldecoder("utf-8")().decode(start)
    except UnicodeDecodeError:
        return False


def save_piped(start, piped, target, password=None):
    """Write what is piped in to target, encrypted if there is a password. Returns its size."""
    with Bar("reading", passing=True, boxed=bool(password)) as bar:
        def write(out):
            chunk = start
            while chunk:
                out.write(chunk)
                bar.add(len(chunk))
                chunk = piped.read(1 << 20)
            return True

        if password:
            Screen.stage(LOCK_MARK, [file_mark(GPG_NAME.sub("", target))])
            if not lock(write, target, password):
                sys.exit("wh: encrypting failed, nothing uploaded")
        else:
            with open(target, "wb") as f:
                write(f)
    return bar.count


def describe(sources):
    """(name, details) for each item being sent."""
    items = []
    for src in sources:
        name = safe_part(os.fsencode(os.path.basename(src)))
        if not os.path.isdir(src):
            items.append((name, human(os.path.getsize(src))))
            continue
        count = size = 0
        for folder, _, files in tree(src):
            for f in files:
                count += 1
                try:
                    size += os.lstat(os.path.join(folder, f)).st_size
                except OSError:
                    pass  # gone already
        items.append((name + "/", f"{plural(count, 'file')}, {human(size)}"))
    return items


def clipboard_command():
    """The command that copies its input to the clipboard, or None."""
    for cmd in (["clip"],) if WINDOWS else (["pbcopy"],) if MAC else (
            ["wl-copy"], ["xclip", "-selection", "clipboard"]):
        if shutil.which(cmd[0]):
            return cmd
    return None


def copy_to_clipboard(text):
    cmd = clipboard_command()
    # some of them stay running, and $(wh file) would wait for them if they had its stdout
    return bool(cmd) and subprocess.run(cmd, input=text.encode(), check=False,
                                       stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL).returncode == 0


def main():
    ap = argparse.ArgumentParser(
        prog="wh", description="Send and receive files and folders through wormhole.app",
        epilog="Run wh on its own to paste a link and receive into the current folder, or the one "
               "given with -d. To send the output of a command: command | wh - -n NAME")
    ap.add_argument("paths", nargs="*", metavar="path-or-link",
                    help="files and/or folders to send (more than one are combined into a "
                         "single archive), - to send what is piped in, or one wormhole.app "
                         "link or code to receive")
    send = ap.add_argument_group("sending")
    send.add_argument("-n", "--name", help="name for the tar or zip (the extension is added), or for "
                                         "what is piped in")
    send.add_argument("-z", "--zip", action="store_true", help="make a zip instead of a tar")
    send.add_argument("-a", "--as-is", action="store_true",
                      help="send the files as they are, without a tar or zip")
    send.add_argument("-p", "--password", action="store_true",
                      help="encrypt the tar or zip with a password (you are prompted for it)")
    send.add_argument("-x", "--exclude", metavar="PATTERN", action="append", default=[],
                      help="leave out files and folders with this name, like node_modules or "
                           "'*.log'; can be repeated")
    send.add_argument("--gitignore", action="store_true",
                      help="leave out what git ignores, and .git itself")
    send.add_argument("-e", "--expire", type=hours, choices=EXPIRE,
                      help="link lifetime in hours (server default if omitted)")
    send.add_argument("-l", "--limit", type=int, choices=sorted(LIMITS), help="max downloads")
    send.add_argument("-m", "--note", metavar="TEXT",
                      help="a note for the recipient, shown when they receive")
    copying = send.add_mutually_exclusive_group()
    copying.add_argument("-c", "--copy-command", action="store_true",
                         help="copy the wh command for the recipient as soon as it is there")
    copying.add_argument("-u", "--copy-url", action="store_true",
                         help="copy the link as soon as it is there")
    send.add_argument("--qr", action="store_true", help="show the link as a QR code")
    send.add_argument("--split", action="store_true",
                      help=f"split anything over {human(MAX_CLOUD)} without asking; the recipient "
                           "then needs wh too")
    get = ap.add_argument_group("receiving")
    get.add_argument("-d", "--dir", metavar="FOLDER",
                     help="the folder to save into (default: the current one); "
                          "created if it doesn't exist")
    get.add_argument("-o", "--output", metavar="-",
                     help="write the file to stdout, for another command to read")
    get.add_argument("--info", action="store_true",
                     help="show what is behind a link, without downloading it")
    get.add_argument("--raw", action="store_true",
                     help="save files as they are: no decrypting or unpacking")
    sent = ap.add_argument_group("links you have sent")
    sent.add_argument("--list", action="store_true",
                      help="list the links sent from this computer that haven't expired, numbered")
    sent.add_argument("--delete", metavar="LINK", nargs="+", default=[],
                      help="delete links, given as a number or a room from --list, a link or a code")
    sent.add_argument("--change", metavar="LINK",
                      help="change the lifetime (-e) or the download limit (-l) of a link sent from "
                           "this computer, given like for --delete")
    ap.add_argument("--no-animation", action="store_true", help="only show the progress bar")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="also show requests, commands, the files being packed or unpacked "
                         "and other details")
    a = ap.parse_args()
    global VERBOSE, ANIMATE, EXCLUDE, GITIGNORE
    VERBOSE, EXCLUDE, GITIGNORE = a.verbose, a.exclude, a.gitignore
    ANIMATE = ANIMATE and not a.no_animation
    sent_links()  # removes the expired ones

    for option, also in (("list", ()), ("delete", ()), ("change", ("expire", "limit"))):
        if not getattr(a, option):
            continue
        if any(value not in (None, False, []) for key, value in vars(a).items()
               if key not in (option, "verbose", "no_animation", *also)):
            ap.error(f"--{option} " + ("only goes with -e and -l" if also else
                                       "doesn't go with files or other options"))
        if a.list:
            return list_links()
        if a.delete:
            return delete_links(a.delete)
        if not a.expire and not a.limit:
            ap.error("--change needs a new lifetime (-e), download limit (-l) or both")
        return change_link(a.change, EXPIRE.get(a.expire), a.limit)

    link = None
    if len(a.paths) == 1:
        # a file can be named like a code, and then the file is meant
        if not (CODE.fullmatch(a.paths[0]) and os.path.lexists(a.paths[0])):
            link = parse_link(a.paths[0])
    elif any(LINK.fullmatch(p) or CODE.fullmatch(p) and not os.path.lexists(p)
             for p in a.paths):
        ap.error("give one link on its own to receive")
    given = [flag for flag, value in (
        ("-n", a.name is not None), ("-z", a.zip), ("-a", a.as_is), ("-p", a.password),
        ("-x", a.exclude), ("--gitignore", a.gitignore), ("-e", a.expire), ("-l", a.limit),
        ("-m", a.note), ("-c", a.copy_command), ("-u", a.copy_url), ("--qr", a.qr),
        ("--split", a.split)) if value]
    if (link or not a.paths) and given:  # name only those that were given
        ap.error(" and ".join([", ".join(given[:-1]), given[-1]] if given[1:] else given)
                 + (" only apply" if given[1:] else " only applies")
                 + " when sending files or folders")
    if a.dir is not None:
        if a.paths and not link:
            ap.error("-d only applies when receiving")
        a.dir = os.path.expanduser(a.dir)
        if not a.dir or os.path.lexists(a.dir) and not os.path.isdir(a.dir):
            ap.error(f"not a folder: {a.dir!r}")
    if a.output is not None:
        if a.output != "-":
            ap.error("-o only takes -, to write to stdout. Use -d to choose a folder")
        if a.paths and not link:
            ap.error("-o only applies when receiving")
        if a.dir is not None:
            ap.error("-o - doesn't save anything, so -d doesn't go with it")
        if not a.info and sys.stdout.isatty():
            ap.error("-o - is for passing the file to another command, as in: wh CODE -o - | less")
    if a.info:
        if a.paths and not link:
            ap.error("--info needs a link")
        if a.raw or a.dir is not None or a.output:
            ap.error("--info doesn't save anything, so -d, -o and --raw don't go with it")
        ANIMATE = False  # nothing is transferred
    if not a.paths:
        Screen.start(outward=True)
        try:
            link = parse_link(ask("paste a wormhole.app link: "))
        except UnicodeDecodeError:
            pass  # something else is piped in
        if not link:
            sys.exit("wh: that isn't a wormhole.app link" + (
                "" if sys.stdin.isatty() else ". To send what is piped in, use: wh -"))
    if link and a.info:
        Screen.start(outward=True)
        return show_info(*link)
    if link and a.output:
        Screen.start(outward=True)
        return receive_to(sys.stdout.buffer, *link, raw=a.raw)
    if link:
        if a.dir:
            try:
                os.makedirs(a.dir, exist_ok=True)
            except OSError as e:
                sys.exit(f"wh: {e}")
        Screen.start(outward=True)
        return receive(*link, raw=a.raw, into=a.dir)
    if a.raw:
        ap.error("--raw only applies when receiving")
    if a.as_is and (a.name is not None or a.zip or a.password or a.split):
        ap.error("-n, -z, -p and --split need a tar or zip, so they don't go with -a")

    piped = a.paths == ["-"]
    if piped:
        if a.zip or a.as_is:
            ap.error("what is piped in is sent as it is, so -z and -a don't go with -")
        if not sys.stdin or sys.stdin.isatty():
            ap.error("- sends what is piped into wh, but nothing is. Use ./- for a file called -")
    elif "-" in a.paths:
        ap.error("- can't be combined with files or folders")

    if WINDOWS:  # its shells leave wildcards to the program
        a.paths = [m for p in a.paths
                   for m in (not os.path.exists(p) and sorted(glob.glob(p)) or [p])]
    sources = [] if piped else resolve_sources(a.paths)
    dropped = None  # (files, size) that -x and --gitignore leave out
    if a.exclude or a.gitignore:
        if not any(map(os.path.isdir, sources)):
            ap.error("-x and --gitignore leave things out of folders, and there is none here")
        if not all(pattern.strip("/") for pattern in a.exclude):
            ap.error("-x needs the name of what to leave out")
        dropped = show_left_out(sources)
        if not any(True for _ in contents(sources)):
            sys.exit("wh: that leaves no files to send")
    warn_secrets(sources)
    as_zip = a.zip or (a.name or "").lower().endswith(".zip")
    ext = ".zip" if as_zip else ".tar.gz"
    if piped:
        name = a.name if a.name is None else check_name(a.name)
    elif a.name is not None:
        name = archive_name(a.name, ext)
    elif len(sources) == 1:
        name = os.path.basename(sources[0]) + ext
    else:
        name = time.strftime("wormhole-%Y%m%d-%H%M%S") + ext
    note = clean_note(a.note or "")
    if len(note) > NOTE_MAX:
        ap.error(f"the note is {len(note)} characters long, the most is {NOTE_MAX}")
    if piped:
        start, rest = take_stdin()
        name = name or time.strftime("wormhole-%Y%m%d-%H%M%S") + (".txt" if is_text(start) else "")
        piped_name = safe_part(os.fsencode(name))
    Screen.start(room=25 + len(note_rows(note)) + (20 if a.qr else 0))
    password = ask_password() if a.password else None
    sent_note = note
    if password:
        name += ".gpg"
        if note:
            sent_note = lock_note(note, password)

    with tempfile.TemporaryDirectory(prefix="wh-", dir=on_disk()) as tmp:
        files, split = None, False
        if piped:
            target = os.path.join(tmp, name)
            step("reading what is piped in…")
            piped_size = save_piped(start, rest, target, password)
        elif len(sources) == 1 and os.path.isfile(sources[0]) and a.name is None \
                and not password and not as_zip:
            target = sources[0]  # a lone file goes up as is
            name = os.path.basename(target)
        elif a.as_is:
            files = [(path, n) for path, n in walk(sources) if not os.path.isdir(path)]
            if not files:
                sys.exit("wh: there are no files in there to send")
            name, target = plural(len(files), "file"), None
        else:
            target = os.path.join(tmp, name)
            step("packing…")
            with Bar("packing", passing=True, boxed=True):
                if Screen.active and Screen.active.wormhole:
                    Screen.stage(ARCHIVE_MARK, name_marks(contents(sources)))
                pack(sources, target, password, as_zip)
            if password:
                Screen.seal(LOCK_MARK)
        if files:
            sizes = [os.path.getsize(path) for path, _ in files]
            size = sum(sizes)
            if too_big(sum(map(encrypted_size, sizes))):
                sys.exit(f"wh: this is {human(size)}, but a Wormhole link can only store "
                         f"{human(MAX_CLOUD)}. Leave out -a, so wh can pack and split it")
        else:
            size = os.path.getsize(target)
            split = needs_split(size + (5000 if note else 0))
            if split and not a.split and not choose_split(name, size):
                return use_website(sources, target if password or piped else None)
            if split and a.limit == 1:
                warn("with -l 1, a download that breaks off can't be continued. -l 5 leaves room "
                     "to try again")

        def share(url, info):
            command = f"wh {link_code(url)}"
            rows = note_rows(note) + listing([(piped_name, human(piped_size))] if piped
                                             else describe(sources))
            shown = safe_part(os.fsencode(name))
            if dropped and dropped[0]:
                rows.append(("Left out", f"{plural(dropped[0], 'file')}, {human(dropped[1])}"))
            if files:
                rows.append(("Sent as", f"separate files  ({human(size)})"))
            elif password or not piped and target != sources[0]:
                rows.append(("Sent as", f"{shown}  ({human(size)})"))
            if "parts" in info:
                rows.append(("Parts", f"{info['parts']}, so the recipient needs wh"))
            if info["expires"]:
                rows.append(("Expires", expiry(info["expires"])))
            if info["downloads"]:
                rows.append(("Downloads", f"up to {info['downloads']}"))
            if password:
                rows.append(("Password", "yes, send it separately from the link"))
            box("Your link", rows, url, GREEN, command)
            if a.qr:
                show_qr(url)
            if not (sys.stdout.isatty() and sys.stderr.isatty()):
                print(url, flush=True)  # for scripts; on a terminal the box has it

            def copy(text, what):
                if copy_to_clipboard(text):
                    done(f"{what} copied to clipboard")
                    return True
                warn(f"couldn't copy the {what} to the clipboard")
                return False

            if a.copy_command or a.copy_url:
                text, what = (command, "command") if a.copy_command else (url, "link")
                if copy(text, what) and shutil.which("notify-send"):
                    subprocess.run(["notify-send", f"Wormhole {what} copied", text], check=False,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if not split:
                step("you can share it now, but keep this running until the upload is done")
                keys = Screen.active and Screen.active.keys
                if keys and keys.thread:
                    actions, hints = {}, []
                    if clipboard_command():
                        actions |= {"c": lambda: copy(command, "command"),
                                    "l": lambda: copy(url, "link")}
                        hints += [f"{style('c', BOLD, CYAN)} to copy the command",
                                  f"{style('l', BOLD, CYAN)} for the link"]
                    if not a.qr:  # with --qr it is already there
                        def qr():
                            actions.pop("q", None)  # once is enough
                            show_qr(url)
                        actions["q"] = qr
                        hints.append(f"{style('q', BOLD, CYAN)} for a QR code")
                    keys.actions = actions
                    if hints:
                        if len(hints) > 1:
                            hints[-1] = "or " + hints[-1]
                        log("  press " + (", " if len(hints) > 2 else " ").join(hints))

        options = {"lifetime": EXPIRE.get(a.expire), "max_downloads": a.limit, "on_ready": share,
                   "note": sent_note}
        if split:
            upload_split(target, name, **options)
        else:
            sending = files  # share() still needs to know how it was without the note
            if note:  # for those who use a browser
                sending = files or [(target, name)]
                taken = {n.split("/")[0].lower() for _, n in sending}
                ext = ".txt.gpg" if password else ".txt"
                title = next(t for t in (f"note{i}{ext}" for i in ["", *range(2, 10**6)])
                             if t not in taken)
                path = os.path.join(tmp, ".note")
                with open(path, "wb") as f:
                    f.write(note_file(sent_note))
                sending = [(path, title), *sending]
            upload(target, name, files=sending, **options)
    done("upload done")

    if split:
        log(f"  the recipient can get wh from {REPO}")
    elif password:
        log(f"  without wh, the recipient can open it with:  {unpack_command(name)}")


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")  # for names the encoding can't show
    # closing the terminal or being killed should clean up like Ctrl-C does
    for name in ("SIGHUP", "SIGTERM", "SIGBREAK"):  # not every system has them all
        sig = getattr(signal, name, None)
        if sig and signal.getsignal(sig) == signal.SIG_DFL:  # leaves nohup alone
            signal.signal(sig, lambda *_: sys.exit("\nwh: stopped"))
    problem = None
    try:
        main()
        Screen.finish()
    except KeyboardInterrupt:
        problem = "\nwh: cancelled"
    except OSError as e:
        problem = f"wh: {e}"
    except SystemExit as e:
        if not isinstance(e.code, str):
            raise
        problem = e.code
    finally:
        Screen.close(failed=bool(problem))
    if problem is not None:
        if problem:
            log(style(problem, RED))
        with contextlib.suppress(OSError):
            sys.stdout.flush()
        os._exit(1)  # sys.exit() would wait for requests that are still going on

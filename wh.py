#!/usr/bin/env python3
"""wh: send and receive files and folders through wormhole.app, end-to-end encrypted.

send:     wh <folder-or-file>... [-n NAME] [-z] [-u] [-p] [-e 1h|2h|6h|12h|24h]
             [-l 1|5|10|20|50|100] [--no-copy] [--split]
receive:  wh            (then paste the link)
          wh '<link>' [--raw]
needs:    python-cryptography (pacman -S python-cryptography), tar, wl-clipboard or xclip,
          gpg (only for password-protected files)

Sending tars folders (a single file goes as is), uploads, prints the share link and copies
it to the clipboard. -z makes a zip instead of a tar and -u leaves out the compression. With
-p the tar or zip is also encrypted with a password (gpg, AES-256), so the link alone is not
enough to open it.

Receiving saves into the current folder. Tars and zips are unpacked and gpg files decrypted,
asking for the password, whether or not they were made with this script. Nothing is overwritten.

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
import getpass
import hashlib
import json
import math
import os
import re
import secrets
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

API = os.environ.get("WH_API", "https://wormhole.app/api")
SITE = "https://wormhole.app"
BUCKET = "socket-dev-prod"  # the B2 bucket the website uses
UA = "Wormhole-Client/1.0"
EXPIRE = {"1h": 3600, "2h": 7200, "6h": 21600, "12h": 43200, "24h": 86400}
LIMITS = {1, 5, 10, 20, 50, 100}

RS = 64 * 1024          # ECE record size
TAG = 16                # GCM tag
REC_DATA = RS - TAG - 1 # plaintext bytes per record (1 byte delimiter)
HEADER_LEN = 16 + 4 + 1 # salt + rs + idlen
PARALLEL = 4
MAX_CLOUD = int(os.environ.get("WH_MAX_SIZE", 5.5e9))  # most the server stores per link
PART = MAX_CLOUD * 10 // 11  # 5 GB, leaves room for the encryption overhead
SITE_MAX = 10e9              # the website's own limit, above MAX_CLOUD it is peer-to-peer
REPO = "https://github.com/jones-sam/wormhole"
INDEX_MAGIC = "wh split file, version 1"

LINK = re.compile(r"(?:https?://)?(?:www\.)?wormhole\.app/([\w-]+)/?(?:#([\w-]*)=*)?", re.ASCII)
TAR_NAME = re.compile(r"\.(tar(\.\w+)?|tgz|tbz2?|txz|tzst)$", re.IGNORECASE)
GPG_NAME = re.compile(r"\.(gpg|pgp|asc)$", re.IGNORECASE)


def log(*a):
    print(*a, file=sys.stderr, flush=True)


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def human(n):
    return f"{n / 1e9:.1f} GB" if n >= 1e9 else f"{n / 1e6:.1f} MB"


def ask(prompt):
    """Like input(), but prompts on stderr so stdout only ever has results."""
    print(prompt, end="", file=sys.stderr, flush=True)
    try:
        return input().strip()
    except (EOFError, KeyboardInterrupt):
        sys.exit("\nwh: cancelled")


def progress(verb, done, total):
    print(f"\r{verb} {done * 100 // max(total, 1):3d}%  {done / 1e6:.1f}/{total / 1e6:.1f} MB",
          end="", file=sys.stderr, flush=True)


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


def ece_decrypt(read, enc_len: int, master: bytes, out):
    """Decrypt one file of enc_len bytes from read(n) into the file object out."""
    header = read(HEADER_LEN)
    if header[16:] != struct.pack(">IB", RS, 0):
        raise ValueError("unexpected encryption header")
    aes, nonce = ece_keys(master, header[:16])
    left, seq = enc_len - HEADER_LEN, 0
    while left:
        n = min(RS, left)
        left -= n
        rec = aes.decrypt(nonce(seq), read(n), None).rstrip(b"\0")
        if rec[-1:] != (b"\x01" if left else b"\x02"):  # 2 marks the last record
            raise ValueError("file is cut short")
        out.write(rec[:-1])
        seq += 1


def pieces(path, master, salt, plen, start=0, size=None):
    buf = bytearray()
    for chunk in ece_stream(path, master, salt, start, size):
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


def build_torrent(name, enc_len, plen, hashes, nonce_hex, created):
    info = {"length": enc_len, "name": name, "nonce": nonce_hex,
            "piece length": plen, "pieces": b"".join(hashes), "private": 1}
    announce = b"wss://wormhole.app/websocket"
    torrent = {"announce": announce, "announce-list": [[announce]],
               "created by": "WebTorrent/0108", "creation date": created,
               "info": info, "private": 1, "url-list": []}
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
    """Ends the program with a message unless something catches it to try again."""


def request(url, method="GET", body=None, headers=None, raw=False, retries=3,
            errors=None):
    """errors maps HTTP status codes to friendlier messages."""
    hdrs = {"User-Agent": UA, **(headers or {})}
    data = body
    if body is not None and not raw:
        data = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
            with urllib.request.urlopen(req, timeout=120) as r:
                out = r.read()
                return json.loads(out) if out and not raw else out
        except urllib.error.HTTPError as e:
            msg = e.read().decode(errors="replace")[:300]
            if e.code in (errors or {}):
                raise RequestFailed(f"wh: {errors[e.code]}")
            if e.code < 500 or attempt == retries:
                raise RequestFailed(f"wh: {method} {url} -> HTTP {e.code}: {msg}")
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            if attempt == retries:
                raise RequestFailed(f"wh: {method} {url} failed: {e}")
        time.sleep(0.5 * 2 ** (attempt - 1))


def needs_split(size):
    enc_len = encrypted_size(size)
    plen = piece_length(enc_len)
    return math.ceil(enc_len / plen) * plen > MAX_CLOUD  # how the website counts it


def upload(path, name, lifetime=None, max_downloads=None, start=0, size=None):
    """Upload a file, or size bytes of it from start, and return the link."""
    if size is None:
        size = os.path.getsize(path)
    enc_len = encrypted_size(size)
    plen = piece_length(enc_len)
    master = secrets.token_bytes(16)   # goes in the URL fragment only
    ece_salt = secrets.token_bytes(16)
    room_salt = secrets.token_bytes(16)

    # pass 1: hash encrypted pieces (streamed, nothing kept in memory)
    log(f"encrypting {name} ({human(size)})…")
    hashes = [hashlib.sha1(p).digest() for p in pieces(path, master, ece_salt, plen, start, size)]
    torrent, info_hash = build_torrent(name, enc_len, plen, hashes,
                                       secrets.token_hex(16), int(time.time()))

    room_req = {"readerToken": b64(hkdf(master, room_salt, b"authentication", 16)),
                "salt": b64(room_salt)}
    room = request(f"{API}/room", "POST", room_req)
    rid = room["id"]
    auth = {"Authorization": "Bearer sync-v1 " + b64(base64.b64decode(room["writerToken"]))}

    request(f"{API}/room/{rid}/uploader-online", "PATCH", headers=auth)
    # expiry and download limit can't be set at creation, they have their own endpoint
    for key, value in (("lifetime", lifetime), ("maxDownloads", max_downloads)):
        if value:
            request(f"{API}/room/{rid}/expiration", "PATCH", {key: value}, headers=auth)
    request(f"{API}/room/{rid}", "PATCH", {
        "infoHash": info_hash,
        "encryptedTorrentFile": b64(encrypt_meta(master, room_salt, torrent)),
        "multiFile": False,
        "sizeMb": round_size_mb(enc_len),
    }, headers={**auth, "Accept": "application/json",
                "Origin": SITE, "Referer": SITE + "/"})

    tokens = []
    while len(tokens) < len(hashes):
        n = min(10, len(hashes) - len(tokens))
        tokens += request(f"{API}/room/{rid}/b2/auth-upload", "POST",
                          {"numTokens": n}, headers=auth)

    # pass 2: re-encrypt (same salt = identical bytes) and upload pieces to B2
    done = 0

    def put(i, data):
        nonlocal done
        if hashlib.sha1(data).digest() != hashes[i]:
            sys.exit("wh: file changed during upload, aborting")
        tok = tokens[i]
        request(tok["uploadUrl"], "POST", data, raw=True, headers={
            "Authorization": tok["authorizationToken"],
            "X-Bz-File-Name": f"{rid}/{i}",
            "X-Bz-Content-Sha1": hashes[i].hex(),
            "Content-Type": "application/octet-stream",
        })
        done += len(data)
        progress("uploading", done, enc_len)

    with ThreadPoolExecutor(PARALLEL) as pool:
        batch = []
        for i, p in enumerate(pieces(path, master, ece_salt, plen, start, size)):
            batch.append(pool.submit(put, i, p))
            if len(batch) >= PARALLEL * 2:  # keep memory bounded
                batch.pop(0).result()
        for f in batch:
            f.result()
    log()

    request(f"{API}/room/{rid}/b2/finish-upload", "POST", {"success": True}, headers=auth)
    return f"{SITE}/{rid}#{b64url(master)}"


# ---------- splitting ----------

def choose_split(name, size):
    """Explain what splitting means for the recipient. True to split, False for the website."""
    count = math.ceil(size / PART)
    log(f"""
{name} is {human(size)}, but a Wormhole link can only store {human(MAX_CLOUD)}.
wh can split it into {count} parts. You still share one link, but the recipient needs
wh too: {REPO}
Without it they would have to download {count} files and join them by hand.
""")
    log("  1  split it: the recipient has wh, or will install it")
    if size <= SITE_MAX:
        log("  2  use the website instead: works for anyone, but you have to keep the page")
        log("     open until they have finished downloading")
    else:
        log(f"     (the website is no alternative here, its limit is {human(SITE_MAX)})")
    log("  q  cancel\n")
    if not sys.stdin.isatty():
        sys.exit("wh: nothing uploaded. Add --split to split without being asked")
    while True:
        answer = ask("choose: ").lower()
        if answer == "1":
            return True
        if answer == "2" and size <= SITE_MAX:
            return False
        if answer in ("q", ""):
            sys.exit("wh: cancelled, nothing uploaded")


def use_website(sources, packed):
    """Open the website. packed is the encrypted tar if there is one: it has to be kept."""
    if packed:
        name = free_name(os.path.basename(packed), os.getcwd())
        log(f"saving {name} here, because the website can't add the password…")
        shutil.move(packed, name)
        sources = [os.path.abspath(name)]
    log(f"drop this on {SITE} and keep the page open until the download has finished:")
    for src in sources:
        log(f"  {src}")
    if shutil.which("xdg-open"):
        subprocess.run(["xdg-open", SITE], check=False,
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
    return f"unzip {q}" if name.endswith(".zip") else None


def make_index(name, size, parts, expires):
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


def upload_split(path, name, lifetime=None, max_downloads=None):
    """Upload path in parts, then an index of them. Returns the link to the index."""
    before = os.stat(path)
    size = before.st_size
    count = math.ceil(size / PART)
    lifetime = lifetime or EXPIRE["24h"]  # the longest there is
    expires = time.time() + lifetime      # when the first part goes
    parts = []
    for i in range(count):
        start = i * PART
        n = min(PART, size - start)
        for attempt in range(3):
            if time.time() > expires:
                sys.exit("wh: the first part expired before the last was uploaded")
            try:
                link = upload(path, f"{name}.part{i + 1:03d}", lifetime, max_downloads, start, n)
                break
            except RequestFailed as e:
                if attempt == 2:
                    raise
                log(f"\n{e}\ntrying part {i + 1} again…")
                time.sleep(10)
        now = os.stat(path)
        if (now.st_size, now.st_mtime_ns) != (before.st_size, before.st_mtime_ns):
            sys.exit("wh: file changed during upload, aborting")
        parts.append((n, link))
    until = time.strftime("%Y-%m-%d %H:%M %Z", time.localtime(expires))
    with tempfile.TemporaryDirectory(prefix="wh-") as tmp:
        index = os.path.join(tmp, "index")
        with open(index, "w", encoding="utf-8") as f:
            f.write(make_index(name, size, parts, until))
        link = upload(index, f"{name}.parts.txt", lifetime, max_downloads)
    log(f"sent in {count} parts, the first one expires {until}")
    return link


# ---------- receiving ----------

def parse_link(text):
    """(room id, master key) if text is a wormhole.app link, else None."""
    m = LINK.fullmatch(text.strip().strip("<>\"'"))
    if not m:
        return None
    try:
        key = base64.urlsafe_b64decode((m[2] or "") + "==")
    except ValueError:
        key = b""
    if len(key) != 16:
        sys.exit("wh: that link is incomplete: it must include everything after the #")
    return m[1], key


def safe_part(raw: bytes) -> str:
    """One component of a sender-chosen path, made safe to create and to print."""
    part = "".join(c if c.isprintable() and c != "/" else "_" for c in raw.decode(errors="replace"))
    return "_" if part in ("", ".", "..") else part


def open_room(rid, master):
    """Wait until the upload is complete, then return (auth headers, torrent info)."""
    errors = {403: "the key in that link is wrong, check that you copied all of it",
              404: "no such link, check that you copied all of it",
              410: "that link has expired or reached its download limit"}
    salt = base64.b64decode(request(f"{API}/room/{rid}/salt", errors=errors)["salt"])
    auth = {"Authorization": "Bearer sync-v1 " + b64(hkdf(master, salt, b"authentication", 16))}
    waiting = False
    while True:
        room = request(f"{API}/room/{rid}", headers=auth, errors=errors)
        if room["cloudState"] == "upload-failed":
            sys.exit("wh: this was never fully uploaded, so it only works in a browser while "
                     "the sender keeps their page open")
        if room["cloudState"] == "uploaded" and room.get("encryptedTorrentFile"):
            break
        if not waiting:
            log("the sender is still uploading, waiting…")
            waiting = True
        time.sleep(5)
    meta = decrypt_meta(master, salt, base64.b64decode(room["encryptedTorrentFile"]))
    return auth, bdecode(meta)[b"info"]


def download(rid, master, folder, into=None):
    """Download and decrypt everything in the room into folder.
    Given the open file into, write the room's only file there instead."""
    auth, info = open_room(rid, master)
    if b"files" in info:
        files = [([safe_part(p) for p in f[b"path"]], f[b"length"]) for f in info[b"files"]]
    else:
        files = [([safe_part(info[b"name"])], info[b"length"])]
    if into and len(files) != 1:
        raise ValueError("expected a single file")
    total, plen, hashes = sum(n for _, n in files), info[b"piece length"], info[b"pieces"]
    count = math.ceil(total / plen)
    if len(hashes) != count * 20:
        raise ValueError("piece list doesn't match the file sizes")
    # check this first: the next request uses up one of the link's downloads
    if total > shutil.disk_usage(folder).free:
        sys.exit(f"wh: not enough disk space here for {human(total)}")
    for parts, n in files:
        log(f"receiving {'/'.join(parts)} ({human(n)})")
    b2 = request(f"{API}/room/{rid}/b2/auth-download", "POST", headers=auth)

    def get(i):
        data = request(f"{b2['downloadUrl']}/file/{BUCKET}/{rid}/{i}", raw=True, retries=7,
                       headers={"Authorization": b2["authorizationToken"]})
        if hashlib.sha1(data).digest() != hashes[i * 20:i * 20 + 20]:
            raise ValueError(f"piece {i} is damaged")
        return data

    buf, batch, following, done = bytearray(), [], 0, 0

    def read(n):
        nonlocal following, done
        while len(buf) < n:
            while following < count and len(batch) < PARALLEL * 2:  # keep memory bounded
                batch.append(pool.submit(get, following))
                following += 1
            if not batch:
                raise ValueError("file is cut short")
            data = batch.pop(0).result()
            done += len(data)
            progress("downloading", done, total)
            buf.extend(data)
        out = bytes(buf[:n])
        del buf[:n]
        return out

    with ThreadPoolExecutor(PARALLEL) as pool:
        try:
            if into:
                ece_decrypt(read, total, master, into)
                return
            for parts, n in files:
                path = os.path.join(folder, *parts)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "xb") as out:
                    ece_decrypt(read, n, master, out)
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
            log()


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


def decrypt(path, target, kind):
    """Decrypt a gpg file to target. False if that didn't work out."""
    name = os.path.basename(path)
    if not shutil.which("gpg"):
        log("wh: install gpg to decrypt this")
        return False
    cmd = ["gpg", "--quiet", "--yes", "--output", target]
    if kind == "key":  # encrypted to someone's key: gpg asks for whatever it needs
        return subprocess.run(cmd + ["--decrypt", path]).returncode == 0
    while True:
        try:
            pw = getpass.getpass(f"password for {name} (empty to skip): ")
        except (EOFError, KeyboardInterrupt):
            log()
            return False
        if not pw:
            return False
        log("decrypting…")
        r = password_pipe(pw)
        res = subprocess.run(cmd + GPG_PASSWORD + ["--passphrase-fd", str(r), "--decrypt", path],
                             pass_fds=(r,), capture_output=True)
        os.close(r)
        if res.returncode == 0:
            return True
        err = res.stderr.decode(errors="replace").strip()
        log("wrong password, try again" if "Bad session key" in err else err)


def is_tar(path):
    """Whether tar can read it and finds something inside (compression is detected)."""
    res = subprocess.run(["tar", "-tf", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    return res.returncode == 0 and bool(res.stdout)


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
                log("this zip has its own password, which wh can't open")
                return False
            if sum(i.file_size for i in items) > shutil.disk_usage(folder).free:
                log("not enough disk space to unpack this")
                return False
            for i in items:
                # extract() keeps everything inside folder, but drops these two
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
        log(f"wh: {e}")
        return False


def unpack(path, tmp):
    """Decrypt and untar or unzip path as far as possible. Returns the paths to keep."""
    encrypted = False
    kind = gpg_kind(path)
    if kind:
        name = GPG_NAME.sub("", os.path.basename(path)) or "decrypted"
        target = os.path.join(tempfile.mkdtemp(dir=tmp), name)
        if not decrypt(path, target, kind):
            log("not decrypted, keeping the encrypted file")
            return [path]
        path, encrypted = target, True
    # an encrypted file may have lost its .tar name, so there the contents decide
    if (encrypted or TAR_NAME.search(path)) and is_tar(path):
        log(f"unpacking {os.path.basename(path)}…")
        folder = tempfile.mkdtemp(dir=tmp)
        # tar itself refuses to write outside the folder it unpacks into
        res = subprocess.run(["tar", "-xf", path, "-C", folder, "--no-same-owner",
                              "--no-same-permissions"])
        os.chmod(folder, 0o700)  # a "." entry in the tar can change this
        if res.returncode == 0:
            return [os.path.join(folder, n) for n in sorted(os.listdir(folder))]
        log("unpacking failed, keeping the tar")
    elif is_zip(path, encrypted):
        log(f"unpacking {os.path.basename(path)}…")
        folder = tempfile.mkdtemp(dir=tmp)
        if unzip(path, folder):
            return [os.path.join(folder, n) for n in sorted(os.listdir(folder))]
        log("not unpacked, keeping the zip")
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


def join_parts(index, folder):
    """Download the parts listed in index into one file in folder. Returns its path.
    Parts that an earlier try finished are kept."""
    name, parts = index
    joined = os.path.join(folder, "joined")
    os.makedirs(joined, exist_ok=True)
    path = os.path.join(joined, name)
    total = sum(n for n, _ in parts)
    with open(path, "r+b" if os.path.exists(path) else "w+b") as f:
        have = f.seek(0, os.SEEK_END)
        if total - have > shutil.disk_usage(folder).free:
            sys.exit(f"wh: not enough disk space here for {human(total)}")
        log(f"{name} ({human(total)}) comes in {len(parts)} parts")
        end = 0
        for i, (n, link) in enumerate(parts, 1):
            start, end = end, end + n
            if have >= end:
                log(f"part {i} of {len(parts)}: already here")
                continue
            log(f"part {i} of {len(parts)}:")
            f.seek(start)
            f.truncate()  # drop what a broken-off try left of this part
            download(*link, folder, into=f)
            if f.tell() != end:
                raise ValueError(f"part {i} has the wrong size")
            f.flush()
    return path


def receive(rid, master, raw=False):
    here = os.getcwd()
    # split files: the index and the parts so far stay here until everything has arrived
    partial = os.path.join(here, f".wh-partial-{rid}")
    saved_index = os.path.join(partial, "index.txt")

    def finish(path, tmp, keep_as_is):
        for p in [path] if keep_as_is else unpack(path, tmp):
            print("saved " + safe_part(os.fsencode(place(p, here))))

    try:
        # inside the current folder, so finished files only need to be renamed
        with tempfile.TemporaryDirectory(prefix=".wh-", dir=here) as tmp:
            got = os.path.join(tmp, "got")
            os.mkdir(got)
            try:
                index = parse_index(saved_index) if os.path.exists(saved_index) else None
                if not index:
                    download(rid, master, got)
                    names = os.listdir(got)
                    only = os.path.join(got, names[0]) if len(names) == 1 else None
                    if only and os.path.isfile(only):
                        index = parse_index(only)
                    if index:
                        os.makedirs(partial, exist_ok=True)
                        os.replace(only, saved_index)
                if index:
                    finish(join_parts(index, partial), tmp, raw)
                    shutil.rmtree(partial)
                    return
            except InvalidTag:
                sys.exit("wh: couldn't decrypt the download, is the link complete?")
            except (KeyError, TypeError, ValueError, IndexError) as e:
                sys.exit(f"wh: the download is damaged or in an unknown format: {e}")
            for name in sorted(os.listdir(got)):
                path = os.path.join(got, name)
                finish(path, tmp, raw or os.path.isdir(path))
    except OSError as e:
        sys.exit(f"wh: {e}")
    except KeyboardInterrupt:
        sys.exit("\nwh: cancelled")
    finally:
        if os.path.exists(partial):
            log(f"not finished. To continue, run wh here again with the same link. To give up,\n"
                f"delete {os.path.basename(partial)}")


# ---------- packing ----------

# The password goes to gpg over a pipe, so it never shows up in the process list.
GPG_PASSWORD = ["--batch", "--no-symkey-cache", "--pinentry-mode", "loopback"]


def password_pipe(password):
    r, w = os.pipe()
    with open(w, "wb") as f:
        f.write(password.encode() + b"\n")
    return r


def archive_name(name, ext):
    """Turn a user-supplied name into <name><ext>."""
    for old in (".tar.gz", ".tgz", ".tar", ".zip"):
        if name.lower().endswith(old):
            name = name[:-len(old)]
            break
    if not name or "/" in name or not name.isprintable():
        sys.exit("wh: --name must be a plain, non-empty file name")
    return name + ext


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
        pw = getpass.getpass("password: ")
        if not pw:
            sys.exit("wh: empty password")
        if getpass.getpass("repeat password: ") != pw:
            sys.exit("wh: passwords don't match")
    except (EOFError, KeyboardInterrupt):
        sys.exit("\nwh: cancelled")
    return pw


def write_zip(sources, out, compress):
    """Zip sources into the path or pipe out. Links are replaced by the file they point to,
    because not every system can unpack them."""
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED,
                         strict_timestamps=False) as z:
        def add(path, name):
            if os.path.isfile(path) or os.path.isdir(path) and not os.path.islink(path):
                z.write(path, name)
            else:
                log(f"leaving out {safe_part(os.fsencode(os.path.basename(path)))}: "
                    "a zip can't hold this kind of file or link")

        def fail(e):
            raise e

        for src in sources:
            parent = os.path.dirname(src)
            add(src, os.path.relpath(src, parent))
            if not os.path.isdir(src):
                continue
            for folder, dirs, files in os.walk(src, onerror=fail):
                for n in sorted(dirs + files):
                    path = os.path.join(folder, n)
                    add(path, os.path.relpath(path, parent))


def pack(sources, target, password=None, as_zip=False, compress=True):
    """Write a tar or zip of sources to target, piped through gpg if a password is given."""
    tar = ["tar", "-c" + ("z" if compress else "") + "f", "-" if password else target]
    for src in sources:  # --add-file also copes with names starting with "-"
        tar += ["-C", os.path.dirname(src), "--add-file=" + os.path.basename(src)]

    def write(out):  # out is a path or a pipe
        if as_zip:
            try:
                write_zip(sources, out, compress)
                return True
            except (OSError, ValueError) as e:
                log(f"wh: {e}")
                return False
        return subprocess.run(tar, stdout=out if password else None).returncode == 0

    if not password:
        if not write(target):
            sys.exit("wh: packing failed, nothing uploaded")
        return

    # piped straight into gpg, so the unencrypted archive is never written to disk
    r = password_pipe(password)
    gpg = subprocess.Popen(
        ["gpg", "--quiet", "--yes", *GPG_PASSWORD, "--passphrase-fd", str(r),
         "--cipher-algo", "AES256", "--s2k-digest-algo", "SHA512", "--s2k-count", "65011712",
         "--compress-algo", "none", "--output", target, "--symmetric"],
        stdin=subprocess.PIPE, pass_fds=(r,))
    os.close(r)
    packed = write(gpg.stdin)
    try:
        gpg.stdin.close()
    except OSError:
        packed = False  # gpg stopped early
    if gpg.wait() or not packed:
        sys.exit("wh: packing failed, nothing uploaded")


def copy_to_clipboard(text):
    for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"]):
        if shutil.which(cmd[0]):
            subprocess.run(cmd, input=text.encode(), check=False)
            return True
    return False


def main():
    ap = argparse.ArgumentParser(
        description="Send and receive files and folders through wormhole.app",
        epilog="Run wh on its own to paste a link and receive into the current folder.")
    ap.add_argument("paths", nargs="*", metavar="path-or-link",
                    help="files and/or folders to send (more than one are combined into a "
                         "single archive), or one wormhole.app link to receive")
    ap.add_argument("-n", "--name", help="name for the tar or zip (the extension is added)")
    ap.add_argument("-z", "--zip", action="store_true", help="make a zip instead of a tar")
    ap.add_argument("-u", "--uncompressed", action="store_true",
                    help="don't compress: quicker for photos, videos and the like")
    ap.add_argument("-p", "--password", action="store_true",
                    help="encrypt the tar or zip with a password (you are prompted for it)")
    ap.add_argument("-e", "--expire", choices=EXPIRE, help="link lifetime (server default if omitted)")
    ap.add_argument("-l", "--limit", type=int, choices=sorted(LIMITS), help="max downloads")
    ap.add_argument("--no-copy", action="store_true", help="don't touch the clipboard")
    ap.add_argument("--raw", action="store_true",
                    help="when receiving, save files as they are: no decrypting or unpacking")
    ap.add_argument("--split", action="store_true",
                    help=f"split anything over {human(MAX_CLOUD)} without asking; the recipient "
                         "then needs wh too")
    a = ap.parse_args()

    link = None
    if len(a.paths) == 1:
        link = parse_link(a.paths[0])
    elif any(LINK.fullmatch(p) for p in a.paths):
        ap.error("give one link on its own to receive")
    if (link or not a.paths) and (a.name is not None or a.password or a.expire
                                  or a.limit or a.split or a.zip or a.uncompressed):
        ap.error("-n, -z, -u, -p, -e, -l and --split only apply when sending files or folders")
    if not a.paths:
        link = parse_link(ask("paste a wormhole.app link: "))
        if not link:
            sys.exit("wh: that isn't a wormhole.app link")
    if link:
        return receive(*link, raw=a.raw)
    if a.raw:
        ap.error("--raw only applies when receiving")

    sources = resolve_sources(a.paths)
    first = os.path.basename(sources[0])
    as_zip = a.zip or (a.name or "").lower().endswith(".zip")
    ext = ".zip" if as_zip else ".tar" if a.uncompressed else ".tar.gz"
    if a.name is not None:
        name = archive_name(a.name, ext)
    elif len(sources) == 1:
        name = first + ext
    else:
        name = time.strftime("wormhole-%Y%m%d-%H%M%S") + ext
    password = ask_password() if a.password else None
    if password:
        name += ".gpg"

    # /tmp is often kept in memory, which is no place for a big tar
    on_disk = "/var/tmp" if "TMPDIR" not in os.environ and os.access("/var/tmp", os.W_OK) else None
    with tempfile.TemporaryDirectory(prefix="wh-", dir=on_disk) as tmp:
        if len(sources) == 1 and os.path.isfile(sources[0]) and a.name is None \
                and not password and not as_zip:
            name, target = first, sources[0]  # a lone file goes up as is
        else:
            target = os.path.join(tmp, name)
            log(f"packing {', '.join(map(os.path.basename, sources))}…")
            pack(sources, target, password, as_zip, not a.uncompressed)
        send, size = upload, os.path.getsize(target)
        if needs_split(size):
            if not a.split and not choose_split(name, size):
                return use_website(sources, target if password else None)
            send = upload_split
        url = send(target, name, EXPIRE.get(a.expire), a.limit)

    if not a.no_copy and copy_to_clipboard(url):
        log("link copied to clipboard")
        if shutil.which("notify-send"):
            subprocess.run(["notify-send", "Wormhole link copied", url], check=False)
    if send is upload_split:
        log(f"the recipient needs wh to receive this: {REPO}")
        if password:
            log("send the password separately from the link")
    elif password:
        log("send the password separately from the link. They can receive it with wh, or unpack with:")
        log(f"  {unpack_command(name)}")
    print(url)


if __name__ == "__main__":
    main()

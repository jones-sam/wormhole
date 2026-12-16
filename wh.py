#!/usr/bin/env python3
"""wh: send and receive files and folders through wormhole.app, end-to-end encrypted.

send:     wh <folder-or-file>... [-n NAME] [-p] [-e 1h|2h|6h|12h|24h]
             [-l 1|5|10|20|50|100] [--no-copy]
receive:  wh            (then paste the link)
          wh '<link>' [--raw]
needs:    python-cryptography (pacman -S python-cryptography), tar, wl-clipboard or xclip,
          gpg (only for password-protected files)

Sending tars folders (a single file goes as is), uploads, prints the share link and copies
it to the clipboard. With -p the tar is also encrypted with a password (gpg, AES-256), so
the link alone is not enough to open it.

Receiving saves into the current folder. Tars are unpacked and gpg files decrypted, asking
for the password, whether or not they were made with this script. Nothing is overwritten.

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
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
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

LINK = re.compile(r"(?:https?://)?(?:www\.)?wormhole\.app/([\w-]+)/?(?:#([\w-]*)=*)?", re.ASCII)
TAR_NAME = re.compile(r"\.(tar(\.\w+)?|tgz|tbz2?|txz|tzst)$", re.IGNORECASE)
GPG_NAME = re.compile(r"\.(gpg|pgp|asc)$", re.IGNORECASE)


def log(*a):
    print(*a, file=sys.stderr, flush=True)


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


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


def ece_stream(path: str, master: bytes, salt: bytes):
    """Yield the encrypted stream: header, then records. Deterministic for a given salt."""
    aes, nonce = ece_keys(master, salt)
    yield salt + struct.pack(">IB", RS, 0)
    with open(path, "rb") as f:
        cur, seq = f.read(REC_DATA), 0
        while cur:
            nxt = f.read(REC_DATA)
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


def pieces(path, master, salt, plen):
    buf = bytearray()
    for chunk in ece_stream(path, master, salt):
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
                sys.exit(f"wh: {errors[e.code]}")
            if e.code < 500 or attempt == retries:
                sys.exit(f"wh: {method} {url} -> HTTP {e.code}: {msg}")
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            if attempt == retries:
                sys.exit(f"wh: {method} {url} failed: {e}")
        time.sleep(0.5 * 2 ** (attempt - 1))


def upload(path, name, lifetime=None, max_downloads=None):
    size = os.path.getsize(path)
    enc_len = encrypted_size(size)
    plen = piece_length(enc_len)
    master = secrets.token_bytes(16)   # goes in the URL fragment only
    ece_salt = secrets.token_bytes(16)
    room_salt = secrets.token_bytes(16)

    # pass 1: hash encrypted pieces (streamed, nothing kept in memory)
    log(f"encrypting {name} ({size / 1e6:.1f} MB)…")
    hashes = [hashlib.sha1(p).digest() for p in pieces(path, master, ece_salt, plen)]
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
        for i, p in enumerate(pieces(path, master, ece_salt, plen)):
            batch.append(pool.submit(put, i, p))
            if len(batch) >= PARALLEL * 2:  # keep memory bounded
                batch.pop(0).result()
        for f in batch:
            f.result()
    log()

    request(f"{API}/room/{rid}/b2/finish-upload", "POST", {"success": True}, headers=auth)
    return f"{SITE}/{rid}#{b64url(master)}"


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


def download(rid, master, folder):
    """Download and decrypt everything in the room into folder."""
    auth, info = open_room(rid, master)
    if b"files" in info:
        files = [([safe_part(p) for p in f[b"path"]], f[b"length"]) for f in info[b"files"]]
    else:
        files = [([safe_part(info[b"name"])], info[b"length"])]
    total, plen, hashes = sum(n for _, n in files), info[b"piece length"], info[b"pieces"]
    count = math.ceil(total / plen)
    if len(hashes) != count * 20:
        raise ValueError("piece list doesn't match the file sizes")
    # check this first: the next request uses up one of the link's downloads
    if total > shutil.disk_usage(folder).free:
        sys.exit(f"wh: not enough disk space here for {total / 1e6:.1f} MB")
    for parts, n in files:
        log(f"receiving {'/'.join(parts)} ({n / 1e6:.1f} MB)")
    b2 = request(f"{API}/room/{rid}/b2/auth-download", "POST", headers=auth)

    def get(i):
        data = request(f"{b2['downloadUrl']}/file/{BUCKET}/{rid}/{i}", raw=True, retries=5,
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


def unpack(path, tmp):
    """Decrypt and untar path as far as possible. Returns the paths to keep."""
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
    return [path]


def place(path, folder):
    """Move path into folder under a free name, never overwriting. Returns the name."""
    name = os.path.basename(path)
    m = TAR_NAME.search(name)  # so a second a.tar.gz becomes "a (1).tar.gz"
    stem, ext = (name[:m.start()], m[0]) if m else os.path.splitext(name)
    if os.path.isdir(path):
        stem, ext = name, ""
    n = 1
    while os.path.lexists(os.path.join(folder, name)):
        name = f"{stem} ({n}){ext}"
        n += 1
    target = os.path.join(folder, name)
    if os.path.isdir(path) and not os.path.islink(path):
        mode = os.stat(path).st_mode & 0o7777
        os.chmod(path, mode | 0o700)  # moving a read-only folder isn't allowed
        os.rename(path, target)
        os.chmod(target, mode)
    else:
        os.rename(path, target)
    return name


def receive(rid, master, raw=False):
    here = os.getcwd()
    try:
        # inside the current folder, so finished files only need to be renamed
        with tempfile.TemporaryDirectory(prefix=".wh-", dir=here) as tmp:
            got = os.path.join(tmp, "got")
            os.mkdir(got)
            try:
                download(rid, master, got)
            except InvalidTag:
                sys.exit("wh: couldn't decrypt the download, is the link complete?")
            except (KeyError, TypeError, ValueError, IndexError) as e:
                sys.exit(f"wh: the download is damaged or in an unknown format: {e}")
            for name in sorted(os.listdir(got)):
                path = os.path.join(got, name)
                keep = [path] if raw or os.path.isdir(path) else unpack(path, tmp)
                for p in keep:
                    final = place(p, here)
                    print("saved " + safe_part(os.fsencode(final)))
    except OSError as e:
        sys.exit(f"wh: {e}")
    except KeyboardInterrupt:
        sys.exit("\nwh: cancelled")


# ---------- packing ----------

# The password goes to gpg over a pipe, so it never shows up in the process list.
GPG_PASSWORD = ["--batch", "--no-symkey-cache", "--pinentry-mode", "loopback"]


def password_pipe(password):
    r, w = os.pipe()
    with open(w, "wb") as f:
        f.write(password.encode() + b"\n")
    return r


def archive_name(name):
    """Turn a user-supplied name into <name>.tar.gz."""
    for ext in (".tar.gz", ".tgz", ".tar"):
        if name.lower().endswith(ext):
            name = name[:-len(ext)]
            break
    if not name or "/" in name or not name.isprintable():
        sys.exit("wh: --name must be a plain, non-empty file name")
    return name + ".tar.gz"


def resolve_sources(paths):
    """Real paths, without repeats. Items sit at the top level of the tar, so names must differ."""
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
        pw = getpass.getpass("password for the tar: ")
        if not pw:
            sys.exit("wh: empty password")
        if getpass.getpass("repeat password: ") != pw:
            sys.exit("wh: passwords don't match")
    except (EOFError, KeyboardInterrupt):
        sys.exit("\nwh: cancelled")
    return pw


def pack(sources, target, password=None):
    """Write a .tar.gz of sources to target, piped through gpg if a password is given."""
    cmd = ["tar", "-czf", "-" if password else target]
    for src in sources:  # --add-file also copes with names starting with "-"
        cmd += ["-C", os.path.dirname(src), "--add-file=" + os.path.basename(src)]
    if not password:
        if subprocess.run(cmd).returncode:
            sys.exit("wh: tar failed, nothing uploaded")
        return

    # piped straight into gpg, so the unencrypted tar is never written to disk
    r = password_pipe(password)
    tar = subprocess.Popen(cmd, stdout=subprocess.PIPE)
    gpg = subprocess.run(
        ["gpg", "--quiet", "--yes", *GPG_PASSWORD, "--passphrase-fd", str(r),
         "--cipher-algo", "AES256", "--s2k-digest-algo", "SHA512", "--s2k-count", "65011712",
         "--compress-algo", "none", "--output", target, "--symmetric"],
        stdin=tar.stdout, pass_fds=(r,))
    os.close(r)
    tar.stdout.close()
    if tar.wait() or gpg.returncode:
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
                         "single tar), or one wormhole.app link to receive")
    ap.add_argument("-n", "--name", help="name for the tar (.tar.gz is added)")
    ap.add_argument("-p", "--password", action="store_true",
                    help="encrypt the tar with a password (you are prompted for it)")
    ap.add_argument("-e", "--expire", choices=EXPIRE, help="link lifetime (server default if omitted)")
    ap.add_argument("-l", "--limit", type=int, choices=sorted(LIMITS), help="max downloads")
    ap.add_argument("--no-copy", action="store_true", help="don't touch the clipboard")
    ap.add_argument("--raw", action="store_true",
                    help="when receiving, save files as they are: no decrypting or unpacking")
    a = ap.parse_args()

    link = None
    if len(a.paths) == 1:
        link = parse_link(a.paths[0])
    elif any(LINK.fullmatch(p) for p in a.paths):
        ap.error("give one link on its own to receive")
    if (link or not a.paths) and (a.name is not None or a.password or a.expire or a.limit):
        ap.error("-n, -p, -e and -l only apply when sending files or folders")
    if not a.paths:
        try:
            print("paste a wormhole.app link: ", end="", file=sys.stderr, flush=True)
            link = parse_link(input())
        except (EOFError, KeyboardInterrupt):
            sys.exit("\nwh: cancelled")
        if not link:
            sys.exit("wh: that isn't a wormhole.app link")
    if link:
        return receive(*link, raw=a.raw)
    if a.raw:
        ap.error("--raw only applies when receiving")

    sources = resolve_sources(a.paths)
    first = os.path.basename(sources[0])
    if a.name is not None:
        name = archive_name(a.name)
    elif len(sources) == 1:
        name = first + ".tar.gz"
    else:
        name = time.strftime("wormhole-%Y%m%d-%H%M%S.tar.gz")
    password = ask_password() if a.password else None
    if password:
        name += ".gpg"

    with tempfile.TemporaryDirectory(prefix="wh-") as tmp:
        if len(sources) == 1 and os.path.isfile(sources[0]) and a.name is None and not password:
            name, target = first, sources[0]  # a lone file goes up as is
        else:
            target = os.path.join(tmp, name)
            log(f"packing {', '.join(map(os.path.basename, sources))}…")
            pack(sources, target, password)
        url = upload(target, name, EXPIRE.get(a.expire), a.limit)

    if not a.no_copy and copy_to_clipboard(url):
        log("link copied to clipboard")
        if shutil.which("notify-send"):
            subprocess.run(["notify-send", "Wormhole link copied", url], check=False)
    if password:
        log("send the password separately from the link. They can receive it with wh, or unpack with:")
        log(f"  gpg -d {shlex.quote(name)} | tar -xz")
    print(url)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""wh: tar files and folders (or take a single file as is), upload to wormhole.app
end-to-end encrypted, print the share link and copy it to the clipboard.

usage:  wh <folder-or-file>... [-n NAME] [-p] [-e 1h|2h|6h|12h|24h]
           [-l 1|5|10|20|50|100] [--no-copy]
needs:  python-cryptography (pacman -S python-cryptography), tar, wl-clipboard or xclip,
        gpg (only for -p)

With -p the tar is also encrypted with a password (gpg, AES-256), so the link alone is
not enough to open it. To unpack:  gpg -d NAME.tar.gz.gpg | tar -xz

How it works (same protocol as the wormhole.app web client):
  1. random 16-byte master key -> stays in the URL fragment, never sent
  2. file encrypted as RFC 8188 aes128gcm (64 KiB records, HKDF-SHA256 keys)
  3. room created at /api/room with an HKDF-derived reader token
  4. an encrypted torrent descriptor (piece hashes) is attached to the room
  5. encrypted pieces go straight to Backblaze B2 with per-piece upload tokens
"""
import argparse
import base64
import getpass
import hashlib
import json
import math
import os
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

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

API = os.environ.get("WH_API", "https://wormhole.app/api")
SITE = "https://wormhole.app"
UA = "Wormhole-Client/1.0"
EXPIRE = {"1h": 3600, "2h": 7200, "6h": 21600, "12h": 43200, "24h": 86400}
LIMITS = {1, 5, 10, 20, 50, 100}

RS = 64 * 1024          # ECE record size
TAG = 16                # GCM tag
REC_DATA = RS - TAG - 1 # plaintext bytes per record (1 byte delimiter)
HEADER_LEN = 16 + 4 + 1 # salt + rs + idlen
PARALLEL = 4


def log(*a):
    print(*a, file=sys.stderr, flush=True)


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def hkdf(key: bytes, salt: bytes, info: bytes, n: int) -> bytes:
    return HKDF(algorithm=SHA256(), length=n, salt=salt, info=info).derive(key)


# ---------- RFC 8188 encryption (matches wormhole-crypto) ----------

def encrypted_size(n: int) -> int:
    return HEADER_LEN + n + (TAG + 1) * max(1, math.ceil(n / REC_DATA))


def ece_stream(path: str, master: bytes, salt: bytes):
    """Yield the encrypted stream: header, then records. Deterministic for a given salt."""
    aes = AESGCM(hkdf(master, salt, b"Content-Encoding: aes128gcm\0", 16))
    nonce_base = hkdf(master, salt, b"Content-Encoding: nonce\0", 12)
    head, tail = nonce_base[:8], struct.unpack(">I", nonce_base[8:])[0]
    yield salt + struct.pack(">IB", RS, 0)
    with open(path, "rb") as f:
        cur, seq = f.read(REC_DATA), 0
        while cur:
            nxt = f.read(REC_DATA)
            pad = b"\x01" if nxt else b"\x02"  # 1 = more records follow, 2 = last
            yield aes.encrypt(head + struct.pack(">I", tail ^ seq), cur + pad, None)
            cur, seq = nxt, seq + 1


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


def round_size_mb(n):
    mb, scale = n / 1e6, 1
    qty = round(mb)
    while qty > 100:
        scale *= 10
        qty = round(mb / scale)
    return qty * scale


# ---------- HTTP ----------

def request(url, method="GET", body=None, headers=None, raw=False, retries=3):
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
        print(f"\ruploading {done * 100 // enc_len:3d}%  {done / 1e6:.1f}/{enc_len / 1e6:.1f} MB",
              end="", file=sys.stderr, flush=True)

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


# ---------- packing ----------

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

    # The password goes over a pipe, so it never shows up in the process list, and
    # the unencrypted tar is never written to disk.
    r, w = os.pipe()
    with open(w, "wb") as f:
        f.write(password.encode() + b"\n")
    tar = subprocess.Popen(cmd, stdout=subprocess.PIPE)
    gpg = subprocess.run(
        ["gpg", "--batch", "--quiet", "--yes", "--no-symkey-cache",
         "--pinentry-mode", "loopback", "--passphrase-fd", str(r),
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
    ap = argparse.ArgumentParser(description="Upload files and folders to wormhole.app")
    ap.add_argument("paths", nargs="+", metavar="path",
                    help="files and/or folders; more than one are combined into a single tar")
    ap.add_argument("-n", "--name", help="name for the tar (.tar.gz is added)")
    ap.add_argument("-p", "--password", action="store_true",
                    help="encrypt the tar with a password (you are prompted for it)")
    ap.add_argument("-e", "--expire", choices=EXPIRE, help="link lifetime (server default if omitted)")
    ap.add_argument("-l", "--limit", type=int, choices=sorted(LIMITS), help="max downloads")
    ap.add_argument("--no-copy", action="store_true", help="don't touch the clipboard")
    a = ap.parse_args()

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
        log("send the password separately from the link. To unpack:")
        log(f"  gpg -d {shlex.quote(name)} | tar -xz")
    print(url)


if __name__ == "__main__":
    main()

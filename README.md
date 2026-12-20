# wh

Send and receive files and folders from the command line through
[wormhole.app](https://wormhole.app), without opening a browser. `wh` packs, encrypts and
uploads them, then prints the share link. At the other end, `wh` takes the link and puts the
files in the current folder.

This is an unofficial client. It isn't affiliated with Wormhole, and it uses the same API as
the website, so it could stop working if that changes.

## Install

`wh` is a single Python script for Linux, macOS and Windows.

### Linux

It needs:

- Python 3 with [`cryptography`](https://cryptography.io)
- GNU `tar`
- `gpg`, only for password-protected files
- `wl-copy` or `xclip`, only for copying the link or command

```sh
git clone https://github.com/jones-sam/wormhole.git
cd wormhole
chmod +x wh.py
mkdir -p ~/.local/bin
ln -s "$PWD/wh.py" ~/.local/bin/wh   # ~/.local/bin must be on your PATH
```

On Arch, install the Python dependency with `sudo pacman -S python-cryptography`.

### macOS

`wh` should work on macOS, but hasn't been tested on a Mac yet. With [Homebrew](https://brew.sh):

```sh
brew install python cryptography     # add gnupg for password-protected files
git clone https://github.com/jones-sam/wormhole.git
cd wormhole
chmod +x wh.py
mkdir -p ~/.local/bin
ln -s "$PWD/wh.py" ~/.local/bin/wh   # ~/.local/bin must be on your PATH
```

Apple's own Python is often too old to unpack tars safely. `wh` then saves the tar as it is.

### Windows

You need [Python](https://www.python.org/downloads/) 3.12 or newer. In PowerShell:

```powershell
git clone https://github.com/jones-sam/wormhole.git
cd wormhole
py -m pip install -r requirements.txt
# add this folder to your PATH, then open a new terminal
[Environment]::SetEnvironmentVariable("Path", [Environment]::GetEnvironmentVariable("Path", "User") + ";$PWD", "User")
```

`wh` then works in PowerShell and Command Prompt, through `wh.cmd`. For password-protected files,
also install [Gpg4win](https://www.gpg4win.org). Nothing else is needed.

Characters that Windows doesn't allow in file names are replaced by `_` when receiving. Stop a
transfer with Ctrl-C: closing the window can leave the link behind until it expires.

## Send

```sh
wh report.pdf                       # one file, uploaded as is
wh photos/                          # a folder, as photos.tar.gz
wh photos/ notes.txt -n holiday     # several items in one tar, holiday.tar.gz
wh photos/ -z                       # a zip instead, photos.zip
wh *.jpg -a                         # separate files, no tar or zip
wh photos/ -p                       # also encrypt the tar with a password
wh photos/ -e 1 -l 5                # expire after 1 hour or 5 downloads
wh project/ -x node_modules         # without some files or folders
pg_dump shop | wh - -n shop.sql     # the output of a command, see below
```

| Option | What it does |
| --- | --- |
| `-n`, `--name NAME` | Name for the tar or zip; the extension is added. With `-` the full name of the file |
| `-z`, `--zip` | Make a zip instead of a tar, for recipients who can't easily open tars |
| `-a`, `--as-is` | Send the files as they are, without a tar or zip |
| `-p`, `--password` | Encrypt the tar or zip with a password, which you are prompted for |
| `-x`, `--exclude PATTERN` | [Leave out](#leaving-things-out) files and folders with this name |
| `--gitignore` | Leave out `.git` and everything git ignores |
| `-e`, `--expire` | Link lifetime in hours: `1`, `2`, `6`, `12` or `24`, the only ones Wormhole allows (`6h` works too) |
| `-l`, `--limit` | Maximum downloads: `1`, `5`, `10`, `20`, `50` or `100` |
| `--split` | Split anything over 5.5 GB [without asking](#files-over-55-gb) |
| `-m`, `--note TEXT` | Add a [note](#notes) for the recipient |
| `-c`, `--copy-command` | Copy the `wh` command for the recipient as soon as it appears |
| `-u`, `--copy-url` | Copy the link as soon as it appears |
| `--qr` | Show the link as a QR code, for example to open it on a phone |
| `--no-animation` | Show only the progress bar; also works when receiving, or set `WH_NO_ANIMATION` |
| `-v`, `--verbose` | Show requests, commands, each file as it is packed or unpacked, and other details; also works when receiving |

The animation shows how the transfer is going: it turns faster or slower when the speed is above
or below average, stops if the connection stalls, and starts to glow near the end. Symbols show
what kind of files they are: images, audio, video, code and so on. Before sending, they go
into a box, with a lock if there is a password, which splits up and goes through the wormhole. When
receiving it is the other way around.

The link appears as soon as the upload starts. You can share it straight away: `wh` at the other
end waits until the upload is complete. Keep the sending `wh` running until then. If it fails or you stop it, the link is removed. (For [split files](#files-over-55-gb) the
link comes at the end.)

Nothing is copied to your clipboard unless you ask. While it uploads, press `c` to copy the `wh`
command for the recipient, or `l` to copy the link. To have that done for you, add `-c` for the
command or `-u` for the link. Press `q`, or add `--qr`, to show the link as a QR code.

In a script, `link=$(wh report.pdf)` gives you just the link, and so does a pipe, as in
`wh report.pdf | tee link.txt`. Set `NO_COLOR` to turn off colours.

Recipients can use `wh` or open the link in a browser. If you used `-p` and they don't have
`wh`, they unpack the download with:

```sh
gpg -d holiday.tar.gz.gpg | tar -xz
```

A zip opens by double-clicking on Windows and macOS. With `-p` it becomes a `.zip.gpg`, which
needs `wh` or `gpg` to open.

With `-a` nothing is packed: in a browser, recipients see the list of files and can download
them one by one. Folders are kept, but not empty ones, file dates or permissions. It can't be
combined with a password or split.

With `-z` and `-a`, links are replaced by the files they point to, and links to folders are
left out. `wh` warns you when a link points outside what you are sending, because then a file from
somewhere else on your computer goes along.

### Leaving things out

```sh
wh project/ -x node_modules -x '*.log'   # these names, at any depth
wh project/ -x build/cache               # only this one
wh project/ -x 'tmp/'                    # only folders
wh project/ --gitignore                  # .git and everything git ignores
```

Put patterns with a `*` in quotes, so the shell leaves them alone. A pattern with a `/` in the
middle is a path inside the folder you send, and there `*` also matches further folders.

`--gitignore` needs `git`, and the folder has to be in a git repository. Files that git doesn't know
yet are sent, unless they are ignored. Empty folders are left out.

Before anything is packed, `wh` shows what each pattern leaves out, and the link's box shows the
total:

```
• -x node_modules leaves out project/node_modules/  (1,204 files, 48.3 MB)
• -x '*.log' leaves out 3 files (2.1 KB): project/debug.log, project/src/a.log, project/src/b.log
```

`-v` lists every name. A pattern that leaves nothing out may be misspelt, and then what you meant to
keep back would be sent, so `wh` asks before going on. Where it can't ask, as in a script, it stops
without sending anything.

When a folder you send has files that often hold passwords or keys, such as `.env`, `*.pem`,
`*.key`, `id_ed25519`, `.npmrc` or `.aws/credentials`, `wh` names them and shows the `-x` options
that would leave them out. It doesn't stop for this: press Ctrl-C to cancel, which also deletes
what was uploaded so far. Examples like `.env.example` aren't counted, and neither are files you
name yourself.

### Piping data in

With `-`, `wh` sends whatever is piped into it as one file:

```sh
journalctl -b | wh -                          # as wormhole-<date>-<time>.txt
pg_dump shop | wh - -n shop.sql               # with a name of your own
tar -c --zstd photos | wh - -n photos.tar.zst # a tar you made yourself
docker logs web 2>&1 | wh - -p                # encrypted with a password
```

It is sent as it is, so `-z` and `-a` don't apply. `wh` has to read all of it before the upload can
start, and keeps it in a temporary file until then, which takes as much disk space. With `-p` that
file is encrypted too. If nothing comes in, nothing is sent, but `wh` can't tell whether the command
stopped halfway: in bash and zsh, `set -o pipefail` makes the whole line fail then, after the upload.

### Notes

```sh
wh photos/ -m "The beach ones are in the second folder"
```

Recipients with `wh` see the note above the list of files before the download starts. In a browser
it is a separate `note.txt` next to the files, or part of the instructions if the upload was split.
Notes can be up to 500 characters. They are encrypted like the files. With `-p` the note is also
encrypted with the password: `wh` asks for it before the download, shows the note, and uses the
same password for the files. In a browser it is then a `note.txt.gpg`, which `gpg -d` can open.

## Links you have sent

```sh
wh --list                           # the links that haven't expired, numbered
wh --delete 2                       # take one back, so nobody can download it any more
wh --change 2 -e 1                  # expire 1 hour after it was sent
wh --change 2 -l 5                  # allow 5 downloads in all
```

`--list` shows the whole link again, so you can still share it if you've lost it, even while
it is still uploading. A file that is split only gets its link at the end, after all the parts. The numbers in
front go from oldest to newest, and they move up when a link is deleted or expires, so check
`--list` again before using one later. `--delete` and `--change` also take the link itself, the
code that `wh` showed when sending, or just the room (the part before the `#`). Split files are
handled as one, with all their parts.

The new lifetime counts from when you sent the link, not from now, and the new limit includes
downloads that were already used. If that means the link ends right away, `wh` asks first.

**Anyone who has the link can delete it** as well, because Wormhole allows that. `wh --delete '<link>'`
also works for links that weren't sent from your computer. Changing them doesn't.

For this, `wh` keeps a small file for each link in `~/.local/state/wh/links` (on Windows in
`%LOCALAPPDATA%\wh\links`), which only you can read. It has the room, the name and size of what
you sent, when it expires, the token that Wormhole gives the sender, and the key from the link. So
like the link itself, it is enough to download the files until they expire, unless they were sent
with a password, which isn't kept. Links sent with older versions of `wh` have no key there, and
`--list` shows only their room. Files for expired links are removed the next time you run `wh`.

## Receive

Go to the folder you want the files in, run `wh`, and paste the link:

```sh
$ wh
paste a wormhole.app link: https://wormhole.app/…#…
```

You can also pass it directly, in quotes so the shell leaves the `#` alone: `wh '<link>'`.

When sending, `wh` also shows a shorter command that the recipient can run instead. It is the end
of the link with a `.` in place of the `#`, so it needs no quotes: `wh <room>.<key>`. Treat it like
the link: anyone who has it can open the files.

To save somewhere else, use `-d`. The folder is created if it doesn't exist:

```sh
wh -d ~/Downloads                   # then paste the link
wh '<link>' -d ~/Downloads
wh '<link>' -o - | psql shop        # pass it to a command instead, see below
```

- Tars and zips are unpacked, and `gpg` files are decrypted after asking for the password. They don't
  have to be made with `wh`, and links created on the website work too. Zips with a password
  of their own are saved as they are.
- If you skip the password or something can't be unpacked, you get the file as it was sent.
- Nothing is overwritten. If a name is taken, the new one becomes `photos (1)`.
- `--raw` saves exactly what was sent, with no decrypting or unpacking.

Each receive counts as one download towards the link's limit.

### Continuing a download

If a download breaks off, run the same command again in the same folder. `wh` checks what is
already there and gets the rest. This also works for [split files](#files-over-55-gb).

Until everything has arrived, the download is in a folder called `<name>.wh-partial`, next to where the
files will go. If you press Ctrl-C, `wh` asks whether to keep it, and removes it if you just press Enter.
If the connection drops, it is kept. Less than 10 MB is never kept. You can always delete the folder
yourself, and once the link has expired, `wh` does that the next time you receive something there.

Continuing normally doesn't count as another download. Only if Wormhole's storage doesn't accept the
first permission any more, `wh` has to ask for a new one, which does. By then the link must still work.

### Piping data out

With `-o -`, the file goes to another command instead of to the disk:

```sh
wh '<link>' -o - | psql shop
wh '<link>' -o - | tar -xz -C /srv            # tars and zips aren't unpacked
wh '<link>' -o - > copy.sql
```

This only works if a single file was sent. A file encrypted with `-p` is decrypted first, for which
it is kept in a temporary file; add `--raw` to get it as it was sent. `-p` also packs files into a
tar, unless they were piped in, so that is what comes out then. Every part is checked before it
is passed on, but if the download breaks off, the other command has already had the beginning. `wh`
then fails, and in bash and zsh `set -o pipefail` makes the whole line fail. It can't be continued.

### Looking first

`--info` shows the files, their sizes, the note, when the link expires and how many downloads are
left. Nothing is downloaded, and it doesn't count towards the limit:

```sh
wh --info '<link>'
```

## Files over 5.5 GB

Wormhole stores at most 5.5 GB per link. For anything bigger, `wh` asks what to do:

- **Split it.** `wh` uploads parts of up to 5 GB, then a small index that lists them, and gives
  you one link to share. The recipient should have `wh` too: it fetches and joins the parts by
  itself. Without it they get a text file with the links and instructions for joining the
  parts by hand.
- **Use the website** (up to 10 GB). This works for anyone, but goes straight from your browser
  to theirs, so you have to keep the page open until they have finished. `wh` can't receive
  these.

If a split download breaks off, you can [continue it](#continuing-a-download). Each part has its own expiry and download limit, so avoid short `-e` times
and `-l 1`. Unpacking can temporarily take up to three times the size of the download.

## How it works

1. Folders, multiple items, and anything with `-n`, `-z` or `-p` are packed into a `.tar.gz`
   or `.zip`, unless you use `-a`. With `-p`, that is piped straight through `gpg` (AES-256), so
   the unencrypted version is never written to disk.
2. `wh` generates a random 128-bit key and encrypts the file with AES-128-GCM
   ([RFC 8188](https://www.rfc-editor.org/rfc/rfc8188)).
3. It creates a room on wormhole.app and attaches an encrypted description of the file,
   including its name and the hashes of its pieces.
4. The encrypted pieces are uploaded directly to Wormhole's storage on Backblaze B2.
5. The key goes in the link after the `#`. Browsers don't send that part to the server, so
   Wormhole never receives the key.

Receiving does the same in reverse, and checks every piece against its hash.

### Who can open a file

Anyone with the full link can download the file and see its name. Without `-p`, they can
open it too. With `-p`, they also need the password. Send it separately from the link, and
make it a strong one, because someone who has the file can keep guessing offline.

# Torus

Build a website and host it as a Tor onion service from your own Windows PC or Android phone. You need no server, no domain and no account anywhere.

## What you can make

Start from a ready-made site and change it in the editor: a video site, a board, a microblog, a wiki or a pastebin. Sites can have member accounts with moderation and picture puzzles to keep bots out, and a built-in Monero wallet can take payments. Pages are plain HTML and CSS with no scripts, and a checker refuses to publish anything that would leak.

You can also mine a vanity onion address that starts with letters you choose.

## Safety

- Sites, keys, visitor data and the wallet live in one encrypted vault
- Each site is served by a sandboxed process that never sees the vault or your passphrase
- What visitors submit is sealed with post-quantum encryption that only the vault can open
- Tor runs inside the app (Arti), with nothing listening on your machine
- Auto-lock, a panic action and a decoy passphrase that opens an empty vault

Torus hasn't been audited. Your device has to stay online for your sites to be reachable, and hosting from home can be traced by timing, so don't rely on it alone if being identified could put you in danger.

## Get it

Download from [Releases](https://github.com/anti-ghostsec/Torus/releases) and check it against `SHA256SUMS.txt`.

- **Windows 10 or 11:** unzip `Torus_*_windows_portable.zip` on an NTFS drive and run `Torus\torus.exe`. SmartScreen warns the first time: choose More info, then Run anyway.
- **Android (64-bit ARM):** install `Torus_*_arm64.apk`.

## Publishing an app you already run

`torus-gateway` puts any web app listening on 127.0.0.1 online as an onion service:

```sh
cargo build --release -p torus-gateway
torus-gateway serve --key onion.key --data tor --to 127.0.0.1:3000
torus-gateway mine --key onion.key PREFIX    # vanity address
```

The editor does the same under **Apps on this computer**. Torus only carries the connections, so the app itself must be safe to put online.

Building from source is in [BUILDING.md](BUILDING.md).

## License

MIT or Apache-2.0, at your option.

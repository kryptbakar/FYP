# Optical updates: intelligence that crosses the gap as light (C2)

**What it does.** A screen outside the gap shows moving two-dimensional codes; a camera inside rebuilds the file. Nothing is plugged in, and the inside machine has no way to answer, so this path cannot carry data out.

**How to run it.**

| Where | Command |
|---|---|
| Staging host | `python tools/optical/pack/pack.py make --cache feed-cache --state site.json --key signing.json --out update.bin` |
| Staging host | `cd tools && python -m optical.player.make_player update.bin player.html`, then open `player.html` full screen and press Start |
| Inside | `cd tools && python -m optical.receiver.receive --camera 0 --out received.bin` |
| Inside | `python tools/optical/pack/pack.py unpack --in received.bin --pubkey feed.pub --out carried/`, then the `feed-sync` command it prints |
| Staging host | `python tools/optical/pack/pack.py accept --state site.json`, once someone at the site says it went in |

Install `tools/optical/requirements.txt` on both machines. The player page needs only a browser.

**How it works.**

- *Transport.* There is no way to ask for a lost picture again, so the file goes through a fountain code: any set of frames slightly larger than the minimum rebuilds it, in any order. Every frame has its own checksum and the whole file has a SHA-256.
- *Trust.* Anyone with a screen can make valid frames, so arriving whole proves nothing. The content is an ordinary signed feed cache, checked against the pinned key before a byte is parsed, with the same allow-list and rollback protection as the disk route.
- *Size.* Only changes since the last accepted update travel. EPSS rows move when the score changes by 0.001 or the rank by 0.01, compared with what the site holds, so the site's copy never drifts further than that. If the site missed an update, the import is refused instead of leaving old rows in place.

**Measured.** Files: `tools/optical/measured-simulated-20261225.json`, `tools/optical/pack/measured-epss-20261225.json`.

| What | Result | Kind |
|---|---|---|
| One week of EPSS changes (6 real weeks, 2025) | 91 to 192 KB, against 1.3 to 1.4 MB for the full file | real EPSS files |
| Frames needed beyond the minimum, with 0 to 50% lost | 2 to 3 on average, at most 7 (of 196) | software channel |
| Speed, 4 codes per picture, 12 pictures a second | 50 kB/s typical view, 25 kB/s poor view | simulated camera |
| Rebuilding 20 MB from its frames | 0.9 s | real, laptop |
| **Speed with a real screen and camera** | **not yet measured** | needs a camera set-up |

**Limits.** The simulated camera has blur, noise, tilt, uneven light and lost, repeated and torn pictures. It has no moire, focus hunting or video compression, so real speed will differ. Nine codes per picture failed in the poor view; use four. KEV, NVD and exploit rows are not in the EPSS sizes above. The camera is a one-way path only if the machine it is plugged into has no other link out. Distro fix verdicts are too large for this route and still travel by disk.

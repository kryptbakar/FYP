# optical.codec: a file as an endless stream of small, self-checking frames

## API (stable, `c2-pack` and others may depend on this)

Put `<repo>/tools` on `sys.path` (or run from inside `tools/`), then:

```python
from optical.codec import encode, Decoder, CodecError

frames = encode(data)                 # iterable of `bytes`, finite by default (about 2x the minimum)
frames = encode(data, forever=True)   # endless: every frame is new, there is no "last" frame
frames = encode(data, count=500, start=0, symbol_size=1200)

dec = Decoder()                       # or Decoder(transfer_id=..., max_bytes=64 * 1024 * 1024)
for f in frames:                      # any order, any subset, duplicates allowed
    dec.add(f)                        # -> str: "accepted" | "duplicate" | "corrupt" | "foreign" | "done"
    dec.progress                      # float 0.0 to 1.0 (1.0 only when the file is rebuilt AND its hash matches)
    if dec.done:
        break
data = dec.result()                   # -> bytes; raises CodecError if not done
```

- `add()` never raises on bad input: camera garbage is normal. It returns what happened and counts it in `dec.stats`.
- `result()` returns bytes only after the whole-file SHA-256 matched. **That is integrity, not authenticity.**
  Anyone with a screen can make valid frames. The caller must verify the signature before using the bytes.
- `data` must be 1 byte to `max_bytes` long. Compress before calling: the codec does not.
- Needs only the standard library and numpy. The camera side (`optical.receiver`) also needs zxing-cpp and OpenCV.

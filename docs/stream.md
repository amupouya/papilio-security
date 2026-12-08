# Secretstream

Use Secretstream when a file or another byte stream should be processed in
bounded chunks. Use [XChaCha20-Poly1305](xchacha.md) instead for independent
records you need to open in any order.

Install the extra from the development checkout.

```bash
python -m pip install '.[secretstream]'
```

Save this as `example.py` and run `python example.py`. It prints `first` and
`last`, one per line.

```python
from papilio_security.crypto.stream import StreamReader, StreamWriter, generate_key

key = generate_key()
writer = StreamWriter(key, aad=b"archive-42")
header = writer.header
frames = (writer.push(b"first"), writer.finish(b"last"))

reader = StreamReader(key, header, aad=b"archive-42")
for frame in frames:
    print(reader.pull(frame).decode())
reader.finish()
```

## Use with storage or a transport

- Create one writer and reader per stream. Your application owns the key,
  I/O, chunk size and framing. Save the native header before the ordered
  ciphertext frames. Give `pull()` exactly one frame per call. If your
  container uses length prefixes, check each size against your limit before
  allocating or reading that frame. Do not collect all frames in memory for
  large inputs.
- `writer.finish()` without a chunk emits an empty final frame. It is still
  required for empty streams. Read through EOF and call `reader.finish()`
  to check for truncation. An extra frame after the final frame is rejected.
- Each successful `pull()` authenticates that chunk, not the completeness of
  the stream. If the destination must be all-or-nothing, write to temporary
  storage and commit it only after `reader.finish()` succeeds. Reordered,
  damaged, or missing frames raise `CryptoError` during reading or at EOF.
- `aad` is optional and applies to every frame. Derive it from trusted
  application context, such as the expected file or archive identity, and
  supply the same bytes to the writer and reader.

The header, ciphertext frames, and final tag use the native
[libsodium Secretstream format](https://doc.libsodium.org/secret-key_cryptography/secretstream).

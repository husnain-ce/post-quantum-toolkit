<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Inside one file

![A curve with seven numbered steps, then a lattice with one point moved a little. Below them runs a tape with the bytes of a sealed file](inside-one-file.gif)

A narrated film of 111 seconds on the algorithms and the structure of a sealed file.
[Watch it with sound](inside-one-file.mp4). The words are also in [captions.vtt](captions.vtt).

The format is a draft. It has been reviewed by its authors only.

## What you see

The tape at the bottom is a real sealed file, eight bytes to a column. All 4,744 bytes come
from [run.json](../film/run.json), which [capture.py](../film/capture.py) recorded. The film moves
along the tape and opens one part after the other.

| Part of the tape | Bytes | What the film explains |
| --- | ---: | --- |
| Header | 1,297 | Policy, purpose and reader. Anybody can read them |
| ML-KEM-768, inside the header | 1,088 | A point near a lattice, with small errors |
| X25519, inside the header | 32 | A secret number of steps on a curve |
| Wrapped key, inside the header | 48 | One hash for both secrets, then HPKE around the file key |
| Header tag | 32 | Why the content key depends on every byte of the header |
| Record | 42 | AES-256-GCM, the number of each record and the mark on the last |
| Signatures | 3,373 | ML-DSA-65 and Ed25519 over every byte before them |

The reader then checks in the order of [SPEC section 7](../../SPEC.md#7-reading-a-file).
For the same steps with every field and label, read the [specification](../../SPEC.md).

## What the pictures simplify

- The curve is `y² = x³ − 1.5x + 1` over ordinary numbers, and the seven steps are real additions
  on it. X25519 uses a curve over whole numbers modulo 2^255 − 19 and a number of steps between 2^254 and 2^255.
  Programs jump and do not take each step. The film counts, because counting shows what is secret.
- "A large quantum computer could count them" means Shor's algorithm. It finds the number without
  counting. No computer that can do this for X25519 is known today.
- The lattice has two dimensions. ML-KEM-768 works with 768 coordinates modulo 3,329, and the
  secret of the key exchange is packed into the point.
- "No fast way back is known" says what people have found so far. It is not a proof.
- The coloured squares stand for secret or derived values. Their shades are not real key bytes.
- Three records are drawn. The recorded file has a single one, because its text has 14 bytes.
- 2^128 steps is the usual estimate for Grover's search over a key of 256 bits. The steps depend on
  each other, so many machines help less than one expects.

## The voice

The voice is synthetic and says only what is in [lines.json](lines.json). It is the default voice of
[Chatterbox](https://github.com/resemble-ai/chatterbox) by Resemble AI (MIT licence). We gave it no
recording of a person to copy. [voice.py](../voice/voice.py) runs it on your own computer, lets a second
program write down what it hears, and keeps a take whose words are right. Chatterbox puts an
inaudible mark in the sound that says it was generated.

## Making it again

You need Node.js 24, ffmpeg and a headless Chromium. `CHROMIUM` and `FFMPEG` name the programs if
they are not on your PATH. From the folder `kit/`:

```sh
python docs/voice/voice.py docs/inside     # only for new words, needs chatterbox-tts and faster-whisper
node docs/inside/render.mjs                # the video, the GIF and the poster
node --test docs/inside/film.test.mjs      # do the words still match the run and SPEC.md?
```

The type is Avenir Next and Menlo, which come with macOS. Other systems use the next font in the list.

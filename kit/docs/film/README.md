# The film

[how-it-works.gif](how-it-works.gif) and [how-it-works.mp4](how-it-works.mp4) show one
file being sealed and opened, in 52 seconds. The picture is drawn from a real run.

| File | What it is |
| --- | --- |
| [capture.py](capture.py) | Seals a note with Go, opens it in three languages, tries files that must be refused, and writes `run.json` |
| [run.json](run.json) | Sealed bytes, the position of each part and the results of the run. It holds no private key |
| [film.js](film.js) | Draws the frame at a given second. Each dot represents one byte of the sealed file decoded from `run.json` |
| [render.mjs](render.mjs) | Turns the frames into the GIF and the video |
| [frames.mjs](frames.mjs) | Runs the browser and ffmpeg, also for the [simulation](../boards/README.md) |

`make film-check` in the folder `kit/` repeats the run and compares it with what the film
says. It opens the fresh Go file with all three commands and checks the layout
and results against the recording. Fresh keys and randomness change the dots.
The original capture tested successful opens on a second Go seal of the same
note. Its private keys were discarded, so the recorded bytes cannot be reopened
by this check.

To look at it in a browser, serve this folder and open `film.html`:

```sh
python3 -m http.server --bind 127.0.0.1 8000
```

To make the two files again you need Node.js 24, ffmpeg and a headless Chromium.
`CHROMIUM` and `FFMPEG` name the programs if they are not on your PATH.

```sh
node render.mjs
```

## What the pictures simplify

- The lattice and the curve are drawn in two dimensions, with small numbers. ML-KEM-768
  works with 768 coordinates modulo 3329. Curve25519 is a curve over whole numbers modulo
  2^255 - 19, not a smooth line. The hops in the film are real additions on the drawn curve.
- "Both secrets are mixed" stands for three steps: the combiner of the hybrid key exchange,
  HPKE, and the encryption of the file key.
- The four ticks group the steps of [SPEC section 7](../../SPEC.md#7-reading-a-file).
- "If the curve falls" shows the intention of the design, not a proof.

## What it says, for readers who cannot see it

1. A copy of a file locked with older public-key maths only is kept and opened years later.
2. You name a purpose, `archive`. The policy decides that the file gets both kinds of lock
   and must be signed.
3. ML-KEM-768 hides a point slightly off a lattice. X25519 reaches a point by hops along a
   curve. Both secrets together wrap the key of the file.
4. The sealed file has 4,744 bytes: 1,088 for the lattice lock, 32 for the curve lock, 14
   for the note, 3,373 for the two signatures, and the rest for the header and checks.
5. Python opens what Go sealed. The policy, both signatures, both locks and every byte of
   the content are checked before the text appears.
6. One byte is changed. The signature check fails and no content comes out.
7. The curve's parts fall away. The lattice's parts are still in place.
8. Go, Python and TypeScript each open what the others seal. The format is a draft, and only
   its authors have reviewed it.

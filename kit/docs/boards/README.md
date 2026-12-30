<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# The two boards

![The parts of the package and which part uses which](architecture.png)

![One file is sealed and opened, then one byte is changed](simulation.gif)

[architecture.excalidraw](architecture.excalidraw) and
[simulation.excalidraw](simulation.excalidraw) open for editing at excalidraw.com.
[simulation.html](simulation.html) is the simulation as a page. Open it in a browser
to stop it, or to go one step at a time. It needs no network. There is also a
[video](simulation.mp4).

## What the simulation shows

It lasts 18 seconds and follows [SPEC](../../SPEC.md) sections 5 to 7 for suite 1, with one
reader and a signature.

1. The policy fixes the suite for the purpose `archive`. A fresh 32-byte file key, F, is drawn.
2. ML-KEM-768 and X25519 each give one secret. SHA3-256 mixes them, and HPKE uses the
   result to lock F for the reader.
3. HKDF derives a header key from F. HMAC with that key covers the whole header H and gives M.
4. A second key comes from F and M. It encrypts the content in pieces of 64 KiB.
5. ML-DSA-65 and Ed25519 both sign. The file has 4,744 bytes: 1,297 for H, 32 for M, 42 for
   the one record and 3,373 for the signature.
6. Open does its checks in a fixed order and returns the text at the end.
7. One byte is changed. The signature check fails, and no content is returned.

It replays the sizes of [one real run](../film/run.json). It does no cryptography itself. The
step "mixes both secrets into one" leaves out that SHA3-256 also takes the one-time key, the
reader's key and a label, and that HPKE runs its own key schedule.
The captions abbreviate the formulas. In particular, the HPKE and HKDF
inputs include versioned labels, and H includes the policy version, signing
flag and recipient count. Use [section 5](../../SPEC.md#5-writing-a-file)
for the exact bytes.

## What keeps them true

`TestPicture` in the Go module compares the black arrows between the modules with the
imports the code may have. `measure/check_docs.py` compares the sizes with the real run.
`make film-check` in the kit folder also checks the playback clock and step
buttons with a simulated range input.
Nothing compares the exported pictures with the two sources, so export them again after a change.

## Making them again

1. `python3 boards.py` writes the two `.excalidraw` files.
2. Export both at excalidraw.com, with their background and a margin of 16. Save the
   first as `architecture.png` and the second as `simulation.svg`, with the fonts embedded.
3. `python3 boards.py page` puts the drawing, its times and `simulation.js` into one page.
4. `node render.mjs` makes the GIF and the video. It needs Node.js 24, ffmpeg and a headless
   Chromium. `CHROMIUM` and `FFMPEG` name the programs if they are not on your PATH.
   Two renders look the same but are not equal byte for byte.

The handwriting is [Excalifont](https://plus.excalidraw.com/excalifont) by Excalidraw,
under the SIL Open Font License 1.1.

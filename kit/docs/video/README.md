<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Tied twice

![A brown paper parcel is tied with a red and a blue cord. Scissors cut the red one, then the blue one on a second parcel. Both parcels stay shut](tied-twice.gif)

A film of 55 seconds for somebody who sees this package for the first time.
[Watch it](tied-twice.mp4). A voice tells the story, and
[captions.vtt](captions.vtt) has its words. The picture above is 13 seconds of it, without sound.

The format is a draft. It has been reviewed by its authors only.

## The idea

A file is a sheet of paper. Encrypting it means wrapping it and tying a cord around
it. The package ties two cords of different make, so that one cut is not enough.
Everything happens on one long table, seen from above. The words are painted on the
table. The camera moves to them and they never fade.

## Storyboard

| Seconds | One idea | Words | Movement |
| --- | --- | --- | --- |
| 0 to 4 | A file can matter for a long time | Some files must stay private for years. | A list of salaries slides in, is wrapped and tied with one red cord |
| 4 to 8 | Taking a copy is easy | Somebody can copy it today. | The parcel travels. A second one slides out of it |
| 8 to 14 | One old cord may not last | A quantum computer could open it years later. | Three days of shadows pass. Scissors cut the cord and the list lies open |
| 14 to 22 | Two cords of different make | So tie it twice. One in use for years. One made to resist quantum computers. | The same list again. Red goes across, blue goes down |
| 22 to 28 | One cut is not enough | Cut either one. The other is meant to hold. | Red is cut on the left, blue on the right. The flap lifts a little and is held |
| 28 to 32 | A signature | Sign it. The seal shows who sent it. | Closer. A stamp presses green wax where the cords cross |
| 32 to 40 | A change is noticed | Change one byte of 4,778 and nothing comes out. | A pin pricks the paper. The seal breaks. The real message slides in |
| 40 to 43 | One language seals | Sealed in Go. | The whole wrapping again, in two seconds |
| 43 to 49 | The others open | Opened in Python. And in TypeScript. | The cords come off uncut. The same list is inside |
| 49 to 55 | What it is, and what it is not yet | hybrid-file-crypto. A draft, reviewed by its authors only. | A label lands on a parcel that fills the picture |

All movement uses one family of easing, cubic. Fast camera moves are blurred as a
shutter would blur them.

## What is real

[capture.py](capture.py) makes keys, seals the list with the Go command and opens that
same file with all three commands. Then it changes one byte and asks all three
again. It writes [run.json](run.json). The size, the two names on the tags, the list,
the commands and the message all come from there. The film shows the start of each
command. The whole line is in `run.json`. The people and amounts are invented, and
the keys are thrown away.

## What the picture simplifies

- X25519 (red) and ML-KEM-768 (blue) each give a secret. Both secrets are mixed into the
  key that locks the file key. Nothing is tied around the content twice.
- "Is meant to hold" is the aim of the design, not a proof. See the
  [threat model](../threat-model.md).
- No quantum computer that can break X25519 is known today. The scissors stand for a
  large one in the future.
- The seal stands for two signatures, ML-DSA-65 and Ed25519. Both must be right. It shows
  who sent a file only if you got the sender's public key from the right place.
- Each sealed file is one file. The two parcels that are cut are two copies of it.

## The voice

It is synthetic and says only what is in [lines.json](lines.json), in the default voice of
[Chatterbox](https://github.com/resemble-ai/chatterbox) by Resemble AI (MIT licence). We gave
it no recording of a person to copy. [voice.py](../voice/voice.py) makes it on your own computer
and checks the words. The sound carries Chatterbox's inaudible mark that says it was generated.

## Making it again

You need Go, Python with `cryptography`, the built TypeScript package, Node.js 24, ffmpeg
and a headless Chromium. `CHROMIUM` and `FFMPEG` name the programs if they are not on
your PATH. From the folder `kit/`:

```sh
python3 docs/video/capture.py              # a new run.json
python3 docs/voice/voice.py docs/video     # only for new words, needs chatterbox-tts and faster-whisper
node docs/video/render.mjs                 # the video, the GIF and the poster
node docs/video/render.mjs still 24 32.5   # single frames, to look at
node docs/video/render.mjs sheet 1 all.png # one small frame per second
```

The type is Avenir Next and Menlo, which come with macOS. Other systems use the next
font in the list, so the lines may come out wider. To watch it in a browser, serve this
folder with `python3 -m http.server --bind 127.0.0.1 8000` and open `film.html`.

## Checks

```sh
python3 docs/video/capture.py --check      # does a fresh run still say the same?
node --test docs/video/film.test.mjs       # does the film say what run.json says?
```

The second one plays the whole film without a browser and collects every word with its
place and size. It fails if a number is on screen that is not in the run, if a result is
typed into the film instead of read from the run, if words rest for less than one
second for every four, or if type is too small to read at 480 pixels wide.
It cannot see the finished files, so render again after a change.

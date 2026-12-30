# Silence is not a no

[silence-is-not-a-no.mp4](silence-is-not-a-no.mp4) and the
[GIF](silence-is-not-a-no.gif) tell in 40 seconds how a scanner can be wrong and how
pqplay shows it. A voice
tells it, and [captions.vtt](captions.vtt) has the words. Every number and result on screen comes from a real run.

![A scan report with one wrong line: TLS 1.2, not offered](silence-is-not-a-no.png)

## Storyboard

A server is a door with a letter slot. A question goes in on paper. An answer comes out of the
same slot, or it does not. A scanner's report comes up from below, because the scanner writes it
and not the server.

| Seconds | One idea | Words | Movement |
| --- | --- | --- | --- |
| 0 to 4 | A report can be wrong | One line of this report is wrong. The server does accept TLS 1.2. | A red bar marks one line. The report drops away and the door is behind it |
| 4 to 10 | The question carries a list | The scanner asked for TLS 1.2. Its list has 128 lines. One of them is old. | The list goes up into the slot, stops at the red line, then runs through |
| 10 to 13 | What came back | No answer. The server hung up. 0 bytes came back. In the report: TLS 1.2 not offered | The slot stays empty. The scanner's note comes up |
| 13 to 16 | The point | Silence is not a no. | The dark of the slot opens until it fills the picture, then closes again |
| 16 to 22 | Ask in another way | Ask again without that line. Now it answers. | The red line is pulled out and falls, the list closes up and goes in. A slip comes out |
| 22 to 28 | What the scanner got right | 583 right answers, 2 wrong. We built the servers, so we can count. testssl.sh, one recorded run. 498 unanswered, 19 failed. | From one line back to the whole sheet of 585 answers |
| 28 to 34 | Two servers, one silence | Do they accept the old line? Both stay silent. Behind the doors they differ. Yes, no | A second door comes in. The old line goes into both. The doors slide open |
| 34 to 37 | An honest answer | Nobody outside can tell. The right answer is unknown | The doors close and one note covers both |
| 37 to 40 | What pqplay is | pqplay. Local servers with known answers. | One door again. Its slip shows a command and the stated answers |

All movement uses one curve, slow at both ends. Words stand still for at least one second for
every four of them, and the test measures it.

## What was run

`capture.py` starts `two-silent-a` and `two-silent-b` on 127.0.0.1 and lets testssl.sh 3.2.1
scan the first through a small relay, with the arguments of the
[recording](../scores/testssl.json). The relay keeps the offer with which testssl.sh asked for
TLS 1.2. The script then sends the same bytes again to both servers, and once more with only
`TLS_RSA_WITH_AES_128_GCM_SHA256` taken out. The first gets no byte back. The second gets a
ServerHello for TLS 1.2.

The score comes from the recording of 30 December 2026, one attempt for each of 97 servers.
[The page of scores](../scores.md) explains how to read it. It is not a ranking.

## What the pictures simplify

- "Silent" means here that the server closes the connection without a reply. No clock is shown,
  because nobody has to wait.
- The list has 127 cipher suites and one marker for safe renegotiation, so the film says lines.
- For the two doors, the picture shows the old line alone. The capture sent the whole offer.
- "Yes" and "no" behind the doors come from the source of the two servers. No client saw them.
- testssl.sh also tried other lists without the old suite. The server refused those that held no
  suite it knows. Later in the same report testssl.sh lists signature algorithms for TLS 1.2, so a
  careful reader could notice that something does not fit. `run.json` keeps those lines.
- On the far sheet the two wrong answers are drawn larger than the others.

## The voice

It is synthetic and says only what is in [lines.json](lines.json), in the default voice of
[Chatterbox](https://github.com/resemble-ai/chatterbox) by Resemble AI (MIT licence). We gave it
no recording of a person to copy. [voice.py](../../../kit/docs/voice/voice.py) makes it on your own
computer and checks the words. The sound carries Chatterbox's inaudible mark that says it was
generated.

## Make it again

You need Python 3.12, Go 1.27, testssl.sh, Node.js 24, ffmpeg and a headless Chromium. `GO`,
`TESTSSL`, `CHROMIUM` and `FFMPEG` name the programs if they are not on your PATH. The film uses the
macOS fonts Avenir Next and Menlo. Other fonts change the picture. Run this in the folder that holds
`go.mod`:

```sh
python3 docs/video/capture.py --check
node --test docs/video/film.test.mjs
node docs/video/render.mjs
```

The first command repeats the run and compares it with `run.json`. Leave out `--check` to record it
anew. The second paints every frame without a browser and compares the words with the captured
bytes, the recording and the page of scores. It also changes the numbers in the run and fails if an
old one stays on screen. The third writes the video, the GIF and the poster.
`node docs/video/render.mjs still 12 33` writes single frames into the current folder.

| File | What it is |
| --- | --- |
| [capture.py](capture.py) | Makes the run and writes [run.json](run.json) |
| [film.js](film.js) | Draws the frame at a given second |
| [film.html](film.html) | Shows the film in a browser, if you serve this folder on 127.0.0.1 |
| [render.mjs](render.mjs), [frames.mjs](frames.mjs) | Turn the frames into files |
| [film.test.mjs](film.test.mjs) | The checks |

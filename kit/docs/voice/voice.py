# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Speaks the lines of one film and says when each one starts.

    python voice.py FILM        FILM is a folder with lines.json

The voice is synthetic: the default voice of Chatterbox (Resemble AI, MIT licence),
run on this computer. It gets no recording of a person to copy. It needs chatterbox-tts, faster-whisper
and ffmpeg. Every take is written down again by a second program, and only a take whose
words are all right is kept.

lines.json holds a list. "text" is the caption. "say" spells a word the way it sounds.
"at" pins a line to a second of a finished film. Without it, lines follow each other.
It writes narration.m4a, captions.vtt and timeline.json into the folder.
"""

import difflib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

os.environ.setdefault("HF_HUB_OFFLINE", "1")

GAP, LEAD, TAIL, TAKES = 0.55, 0.7, 2.6, 6


def words(text):
    text = text.lower().replace("-", " ")
    for a, b in [(r"\bkem\b|\bchem\b|\bkim\b|\bkemp\b", "kem"), (r"\bdraught\b", "draft")]:
        text = re.sub(a, b, text)
    return re.sub(r"[^a-z0-9]", "", text)


def seconds(path):
    out = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(path)],
                         capture_output=True, text=True, check=True).stdout
    return float(out)


def master(raw, out):
    trim = "silenceremove=start_periods=1:start_threshold=-45dB,areverse"
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-i", str(raw), "-af",
                    f"{trim},{trim},aresample=48000,highpass=f=70,acompressor=threshold=-22dB:ratio=2:attack=8:release=140:makeup=2,"
                    "loudnorm=I=-17:TP=-1.5:LRA=8,afade=t=in:d=0.02", "-ar", "48000", "-ac", "1", "-ac", "1", str(out)], check=True)


def stamp(t):
    return f"{int(t // 3600):02d}:{int(t // 60) % 60:02d}:{t % 60:06.3f}"


def main():
    film = Path(sys.argv[1]).resolve()
    again = {int(n) for n in sys.argv[2:]}
    lines = json.loads((film / "lines.json").read_text())
    takes = Path(os.environ.get("TAKES", film / "takes"))
    takes.mkdir(parents=True, exist_ok=True)

    import torch
    import torchaudio
    from chatterbox.tts import ChatterboxTTS
    from faster_whisper import WhisperModel

    speaker = ChatterboxTTS.from_pretrained(device="mps" if torch.backends.mps.is_available() else "cpu")
    listener = WhisperModel("small.en", device="cpu", compute_type="int8")
    kept = []
    for i, line in enumerate(lines):
        want = words(line.get("heard", line["text"]))
        best = None
        for n in range(TAKES):
            raw, out = takes / f"{i:02d}-{n}-raw.wav", takes / f"{i:02d}-{n}.wav"
            if i in again or not raw.exists():
                torch.manual_seed(1000 * (i + 1) + n + (500 if i in again else 0))
                made = speaker.generate(line.get("say", line["text"]), exaggeration=0.42, cfg_weight=0.42, temperature=0.65)
                torchaudio.save(str(raw), made, speaker.sr)
            master(raw, out)
            heard = " ".join(s.text.strip() for s in listener.transcribe(str(out), language="en")[0])
            same = difflib.SequenceMatcher(None, want, words(heard)).ratio()
            print(f"{i}.{n} {seconds(out):5.2f}s {same:.2f} {heard}", flush=True)
            if best is None or same > best[0]:
                best = (same, out, heard)
            if same == 1:
                break
        kept.append(best)

    t, timeline = LEAD, []
    for i, (line, (same, path, heard)) in enumerate(zip(lines, kept)):
        long = seconds(path)
        start = line.get("at", t)
        assert start >= t - GAP, f"line {i} starts at {start}, but the one before it ends at {t - GAP:.2f}"
        timeline.append({"text": line["text"], "from": round(start, 2), "to": round(start + long, 2)})
        t = start + long + line.get("rest", GAP)
        if same < 1:
            print(f"listen to line {i}: {heard}", file=sys.stderr)
    (film / "timeline.json").write_text(json.dumps({"seconds": round(t + TAIL), "lines": timeline}, indent=1) + "\n")
    cues = "".join(f"\n{stamp(x['from'])} --> {stamp(x['to'] + 0.3)}\n{x['text']}\n" for x in timeline)
    (film / "captions.vtt").write_text("WEBVTT\n" + cues)
    parts = [f"[{i}]adelay={round(x['from'] * 1000)}[a{i}]" for i, x in enumerate(timeline)]
    mix = ";".join(parts) + ";" + "".join(f"[a{i}]" for i in range(len(kept))) + f"amix={len(kept)}:normalize=0:duration=longest[out]"
    files = [arg for _, path, _ in kept for arg in ("-i", str(path))]
    subprocess.run(["ffmpeg", "-v", "error", "-y", *files, "-filter_complex", mix, "-map", "[out]", "-ar", "48000",
                    "-c:a", "aac", "-b:a", "80k", "-map_metadata", "-1", "-fflags", "+bitexact", "-flags:a", "+bitexact", str(film / "narration.m4a")], check=True)
    print(f"{film.name}: {t + TAIL:.1f} seconds")


if __name__ == "__main__":
    main()

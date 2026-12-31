#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Lay out the two boards. See README.md in this folder for the steps.

python3 boards.py         write the two .excalidraw files
python3 boards.py page    put simulation.svg and simulation.js into one page
"""

import json
import pathlib
import re
import sys
import zlib

HERE = pathlib.Path(__file__).resolve().parent
INK, BLUE, RED, GREEN, ORANGE, SOFT = "#1e1e1e", "#1864ab", "#c92a2a", "#2b8a3e", "#d9480f", "#5c5f66"


class Board:
    def __init__(self):
        self.e = []

    def _add(self, kind, x, y, w, h, **k):
        n = len(self.e)
        seed = zlib.crc32(f"{kind}{n}{x}{y}".encode()) % 2**31
        d = dict(
            id=k.pop("id", f"e{n}"),
            type=kind,
            x=x,
            y=y,
            width=w,
            height=h,
            angle=0,
            strokeColor=INK,
            backgroundColor="transparent",
            fillStyle="solid",
            strokeWidth=2,
            strokeStyle="solid",
            roughness=1,
            opacity=100,
            groupIds=[],
            frameId=None,
            index=None,
            roundness=None,
            seed=seed,
            version=1,
            versionNonce=seed,
            isDeleted=False,
            boundElements=[],
            updated=1,
            link=None,
            locked=False,
        )
        d.update(k)
        self.e.append(d)
        return d

    def box(self, x, y, w, h, color=INK, fill="transparent", style="solid", **k):
        return self._add(
            "rectangle",
            x,
            y,
            w,
            h,
            strokeColor=color,
            backgroundColor=fill,
            fillStyle=style,
            roundness={"type": 3},
            **k,
        )

    def note(self, x, y, w, h, fill="#fff3bf", tilt=0.0):
        return self._add(
            "rectangle", x, y, w, h, strokeColor="#adb5bd", strokeWidth=1, backgroundColor=fill, angle=tilt
        )

    def text(self, x, y, s, size=20, color=INK, w=None, align="left", tilt=0.0, **k):
        lines = s.split("\n")
        w = w or max(map(len, lines)) * size * 0.55
        return self._add(
            "text",
            x,
            y,
            w,
            size * 1.25 * len(lines),
            strokeColor=color,
            angle=tilt,
            text=s,
            originalText=s,
            fontSize=size,
            fontFamily=5,
            textAlign=align,
            verticalAlign="top",
            containerId=None,
            lineHeight=1.25,
            autoResize=False,
            strokeWidth=1,
            **k,
        )

    def arrow(self, *pts, color=INK, dash=False, head="arrow", uses=None, width=2, curve=True, **k):
        x, y = pts[0]
        p = [[a - x, b - y] for a, b in pts]
        xs, ys = [q[0] for q in p], [q[1] for q in p]
        if uses:
            k["customData"] = {"uses": uses}
        return self._add(
            "arrow",
            x,
            y,
            max(xs) - min(xs),
            max(ys) - min(ys),
            points=p,
            lastCommittedPoint=None,
            startBinding=None,
            endBinding=None,
            startArrowhead=None,
            endArrowhead=head,
            elbowed=False,
            strokeColor=color,
            strokeStyle="dashed" if dash else "solid",
            strokeWidth=width,
            roundness={"type": 2} if curve else None,
            **k,
        )

    def card(self, x, y, w, h, title, body="", color=INK, fill="#ffffff", size=24, small=16, **k):
        self.box(x, y, w, h, color, fill, **k)
        self.text(x + 14, y + 10, title, size, color, w - 28)
        if body:
            self.text(x + 14, y + 12 + size * 1.3, body, small, INK, w - 28)

    def save(self, path, background="#fffefa"):
        json.dump(
            dict(
                type="excalidraw",
                version=2,
                source="hybrid-file-crypto",
                elements=self.e,
                appState=dict(viewBackgroundColor=background, gridSize=None),
                files={},
            ),
            open(HERE / path, "w"),
            indent=1,
        )


def architecture():
    b = Board()
    b.text(50, 30, "hybrid-file-crypto, how it is built", 40)
    b.text(
        52,
        86,
        "The same modules in Go, Python, TypeScript and Rust. They share one written format and no code. Version 0, a draft.",
        20,
        SOFT,
    )

    # who calls
    b.text(60, 160, "who calls it", 22, SOFT)
    b.card(50, 200, 270, 92, "your program", "links the library", BLUE, "#e7f5ff")
    b.card(
        50,
        320,
        270,
        116,
        "hfc command",
        "one in each language: keygen,\npolicy, seal, open, inspect",
        BLUE,
        "#e7f5ff",
    )
    b.card(
        50,
        464,
        270,
        150,
        "hfc serve",
        "optional, Go only\nHTTP on a Unix socket, 0600\nkeeps the keys in one place\n4 requests at a time",
        BLUE,
        "#e7f5ff",
        strokeStyle="dashed",
    )

    # library
    b.box(400, 150, 850, 740, SOFT, "transparent", strokeStyle="dashed", strokeWidth=2)
    b.text(425, 164, "the library, inside your process", 22, SOFT)
    b.text(425, 196, "opens no network or file, starts nothing", 15, SOFT)
    A, G = INK, "#ffffff"
    b.card(745, 195, 235, 92, "api", "Seal  Open  Inspect", A, G)
    b.card(470, 395, 210, 132, "policy", "purpose decides:\nwhich suite, signed\nor not, how old", A, G)
    b.card(750, 395, 225, 132, "envelope", "every step in the\norder of SPEC 5\n(write) and 7 (read)", A, G)
    b.card(1035, 395, 200, 132, "keys", "text form and IDs\nsecrets are kept as\n32 to 80 byte seeds", A, G)
    b.card(905, 600, 205, 106, "format", "where each byte is\nand every limit", A, G)
    b.box(515, 745, 645, 128, GREEN, "#d3f9d8", "hachure", strokeWidth=3)
    b.text(533, 754, "suites", 26, GREEN)
    b.text(
        650,
        760,
        "1  ML-KEM-768 + X25519,  ML-DSA-65 + Ed25519\n2  ML-KEM-1024 + P-384,  ML-DSA-87 + ECDSA P-384\n3  ML-KEM-1024,  ML-DSA-87\nall use HPKE, HKDF and AES-256-GCM",
        17,
    )

    # who may import whom: checked against the code by a test
    b.arrow((862, 289), (858, 340), (863, 391), uses="api envelope")
    b.arrow((742, 272), (640, 305), (586, 391), uses="api policy")
    b.arrow((982, 256), (1090, 300), (1134, 391), uses="api keys")
    b.arrow((742, 246), (530, 290), (436, 420), (440, 650), (516, 790), uses="api suites")
    b.arrow((747, 455), (716, 449), (684, 457), uses="envelope policy")
    b.arrow((978, 460), (1010, 452), (1031, 460), uses="envelope keys")
    b.arrow((925, 530), (960, 562), (992, 596), uses="envelope format")
    b.arrow((832, 530), (815, 640), (822, 741), uses="envelope suites")
    b.arrow((560, 530), (560, 640), (596, 741), uses="policy suites")
    b.arrow((1160, 530), (1172, 650), (1098, 741), uses="keys suites")

    # callers
    b.arrow((323, 252), (360, 244), (392, 240), color=BLUE, head=None)
    b.arrow((323, 376), (368, 350), (380, 270), (396, 241), color=BLUE, head=None)
    b.arrow((323, 540), (376, 480), (384, 290), (398, 240), color=BLUE, head=None)
    b.arrow((392, 240), (560, 230), (741, 222), color=BLUE, width=3)
    b.card(
        50,
        690,
        270,
        142,
        "census and plan",
        "Go only. Finds files that are\nstill on old keys, and plans\nthe change night by night",
        INK,
        "#f8f0fc",
    )
    b.arrow((40, 440), (18, 560), (22, 690), (46, 752), dash=True, color=SOFT)

    # vendors
    b.text(1345, 646, "somebody else's cryptography", 22, SOFT)
    for i, (t, s) in enumerate(
        [
            ("Go standard library", "for Go"),
            ("OpenSSL", "for Python, through cryptography"),
            ("Node or Bun", "for TypeScript"),
            ("Published crates", "for Rust: hpke, ml-dsa and others"),
        ]
    ):
        b.card(1345, 684 + i * 72, 330, 62, t, "", ORANGE, "#fff4e6", 20)
        b.text(1360, 716 + i * 72, s, 15, SOFT)
        b.arrow((1164, 790 + i * 14), (1250, 764 + i * 36), (1341, 716 + i * 72), color=ORANGE)

    # the file
    b.text(1345, 150, "one sealed file", 22, SOFT)
    for y, h, name, body, fill in [
        (
            188,
            116,
            "H  header",
            "policy ID and version, time, purpose,\nsigner ID if signed, for each of 1 to 64\nreaders: ID, enc, wrapped file key",
            "#e7f5ff",
        ),
        (304, 58, "M  tag", "", "#ffe3e3"),
        (362, 92, "records", "pieces of 64 KiB, each with its\nown nonce, number and tag", "#ffffff"),
        (454, 74, "S  signature", "over everything above it", "#fff3bf"),
    ]:
        b.box(1345, y, 330, h, INK, fill, strokeWidth=2)
        b.text(1360, y + 7, name, 20)
        if body:
            b.text(1360, y + 34, body, 15, SOFT)
    b.text(1450, 314, "HMAC over all of H,\nit also ties in the records", 15, SOFT)
    b.arrow((1113, 640), (1275, 590), (1341, 420), dash=True, color=SOFT)
    b.text(1294, 594, "lays it out", 16, SOFT)

    # remarks in red pen
    b.text(500, 912, "the only module that may call cryptography. A test reads every import.", 19, RED)
    b.arrow((640, 908), (612, 896), (600, 878), color=RED)
    b.note(622, 570, 172, 112, "#fff3bf", -0.035)
    b.text(634, 582, "A file never brings\nits own policy.\nThe caller does.", 17, INK, tilt=-0.035)

    # how the copies are kept the same
    b.text(60, 975, "how we keep the copies the same", 22, SOFT)
    b.card(60, 1015, 190, 92, "SPEC.md", "the contract", INK, "#fff3bf")
    b.card(330, 1015, 230, 92, "test vectors", "531 cases, all readers", INK, "#ffffff")
    for i, n in enumerate(["Go", "Python", "TypeScript", "Rust", "C reader"]):
        b.box(640 + i * 134, 1022, 122, 76, INK, "#e7f5ff" if i < 4 else "#f1f3f5")
        b.text(640 + i * 134, 1047, n, 20, INK, 122, "center")
    b.arrow((254, 1060), (290, 1053), (326, 1061))
    b.arrow((564, 1060), (600, 1052), (635, 1060))
    b.arrow((1302, 1060), (1338, 1052), (1374, 1060))
    b.text(1385, 1018, "same answer each time?\n786,420 comparisons\n0 disagreements", 20, GREEN)
    b.save("architecture.excalidraw")


def simulation():
    class Timed(Board):
        now = 0.0

        def _add(self, *a, **k):
            d = super()._add(*a, **k)
            d.setdefault("customData", {})["at"] = self.now
            return d

    b = Timed()
    LAT, CUR = "#1864ab", "#c92a2a"
    moves = []

    def flow(t, dur, pts, label="", color=INK, **k):
        """An arrow that draws itself while a labelled token runs along it."""
        b.now = t
        b.arrow(*pts, color=color, **k)
        moves.append(dict(at=t, dur=dur, pts=pts, label=label, color=color))

    b.now = -1
    b._add("rectangle", 0, 0, 1600, 900, strokeColor="#fffefa", backgroundColor="#fffefa")
    b.text(40, 22, "Sealing and opening one file, step by step", 32)
    b.text(40, 66, "suite 1, one reader, signed. Sizes are from a real run.", 18, SOFT)
    b.text(40, 632, "OPEN", 24, SOFT)
    b.text(40, 104, "SEAL", 24, SOFT)

    b.now = 0.2
    b.card(40, 146, 205, 116, "policy", "archive must use\nsuite 1 and be signed", INK, "#fff3bf")
    b.now = 1.1
    b.card(40, 322, 205, 104, "F, the file key", "32 random bytes,\nfor this file only", GREEN, "#d3f9d8")
    b.now = 2.0
    b.card(360, 120, 225, 92, "ML-KEM-768", "lattice, reader's key", LAT, "#e7f5ff")
    b.card(360, 238, 225, 92, "X25519", "curve, one-time key", CUR, "#ffe3e3")
    flow(1.4, 0.5, [(248, 190), (300, 170), (356, 164)])
    flow(1.4, 0.5, [(248, 220), (300, 262), (356, 280)])
    flow(2.7, 0.7, [(588, 160), (650, 164), (706, 196)], "secret 1", LAT)
    flow(2.7, 0.7, [(588, 288), (650, 280), (706, 240)], "secret 2", CUR)
    b.now = 3.3
    b.card(710, 170, 205, 98, "SHA3-256", "mixes both secrets\ninto one", INK, "#ffffff")
    flow(3.7, 0.6, [(918, 218), (965, 212), (1012, 218)], "32 B")
    b.now = 4.2
    b.card(
        1016, 156, 250, 124, "HPKE", "HKDF-SHA256, then\nAES-256-GCM locks F\nfor this reader", INK, "#ffffff"
    )
    flow(3.9, 0.9, [(248, 352), (470, 372), (900, 352), (1060, 284)], "F", GREEN)
    b.now = 4.6
    b.card(360, 432, 225, 92, "HKDF-SHA256", "F gives a header key\nand a payload key", INK, "#ffffff")
    flow(4.5, 0.5, [(248, 400), (300, 440), (356, 470)], "F", GREEN)
    flow(5.6, 0.6, [(588, 466), (640, 456), (690, 464)], "header key")
    b.now = 6.1
    b.card(694, 420, 215, 92, "HMAC", "over all of H, gives M", INK, "#ffffff")
    flow(6.4, 0.6, [(912, 462), (965, 452), (1014, 462)], "payload key")
    b.text(918, 486, "depends\non M", 15, RED)
    b.now = 6.9
    b.card(
        1018, 414, 248, 98, "AES-256-GCM", "each 64 KiB piece, its\nnumber and if it is last", INK, "#ffffff"
    )
    b.now = 8.1
    b.card(
        1340,
        146,
        225,
        134,
        "sign",
        "SHA-512 of H, M, records\nML-DSA-65 and Ed25519\nboth must sign",
        ORANGE,
        "#fff4e6",
    )

    # the file, filled as the parts arrive
    X = [
        (150, 560, "H", "1,297 B", "#d0ebff", 5.2),
        (716, 90, "M", "32 B", "#ffe3e3", 7.0),
        (812, 210, "record", "42 B", "#ffffff", 7.7),
        (1028, 400, "S", "3,373 B", "#ffec99", 9.3),
    ]
    b.now = -1
    b.text(40, 556, "the file", 20, SOFT)
    for x, w, n, s, c, t in X:
        b.now = t
        b.box(x, 542, w, 58, INK, c)
        b.text(x, 548, n, 22, INK, w, "center")
        b.text(x, 574, s, 15, SOFT, w, "center")
    b.now = 9.5
    b.text(1440, 556, "4,744 bytes", 20)
    flow(3.0, 0.9, [(600, 206), (624, 320), (608, 470), (604, 538)], "1,088 B", LAT, dash=True, head="arrow")
    flow(3.2, 0.9, [(420, 332), (346, 420), (346, 538)], "32 B", CUR, dash=True)
    flow(4.7, 0.7, [(1100, 284), (1000, 392), (690, 404), (660, 538)], "wrapped F, 48 B", GREEN, dash=True)
    flow(6.6, 0.5, [(790, 516), (770, 528), (762, 538)], "M")
    flow(7.3, 0.5, [(1090, 516), (1030, 530), (930, 538)], "")
    flow(
        8.0,
        0.5,
        [(1000, 536), (1160, 527), (1296, 490), (1330, 380), (1396, 284)],
        "H, M, record",
        ORANGE,
        dash=True,
    )
    flow(8.8, 0.6, [(1482, 284), (1500, 430), (1410, 538)], "S", ORANGE)

    STEPS = [
        "size\nlimits",
        "structure",
        "policy",
        "both\nsignatures",
        "is there a\nkey for me",
        "unwrap F, check M,\nopen each record",
        "return\nthe text",
    ]
    x = 150
    cells = []
    for i, s in enumerate(STEPS):
        w = [120, 130, 120, 150, 160, 230, 130][i]
        b.now = 10 + i * 0.42
        b.box(x, 660, w, 84, INK, "#ffffff")
        b.text(x, 668 if "\n" in s else 680, s, 19, INK, w, "center")
        cells.append((x, w))
        if i < 6:
            b.arrow((x + w + 4, 702), (x + w + 14, 699), (x + w + 26, 702))
        x += w + 30
    b.now = 999
    b.text(
        0, 860, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789,.:;=()[]|+-\"'/", 8, opacity=0
    )
    b.save("simulation.excalidraw")
    return dict(
        moves=moves,
        cells=cells,
        at=[e["customData"]["at"] for e in b.e],
        kind=[e["type"] for e in b.e],
    )


def page():
    svg = re.sub(r"<metadata>.*?</metadata>", "", (HERE / "simulation.svg").read_text(), flags=re.S)
    data = simulation()
    (HERE / "simulation.html").write_text(f"""<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>Sealing and opening one file, step by step</title>
<style>
  body {{ margin: 0; background: #fffefa; font: 16px system-ui, sans-serif }}
  #board svg {{ display: block; width: 100%; height: auto }}
  form {{ display: flex; gap: 12px; align-items: center; padding: 8px 24px 16px; max-width: 900px }}
  input {{ flex: 1 }}
  button {{ font: inherit; padding: 6px 14px }}
</style>
<div id="board">{svg}</div>
<form>
  <button type="button" id="back">Back</button>
  <button type="button" id="play">Pause</button>
  <button type="button" id="next">Next step</button>
  <input type="range" id="time" min="0" step="0.02" aria-label="Second">
</form>
<script>
{(HERE / "simulation.js").read_text()}
load({json.dumps(data, separators=(",", ":"))});
const by = (id) => document.getElementById(id), time = by("time");
let running = !matchMedia("(prefers-reduced-motion: reduce)").matches, last;
// Keep the clock separate. The slider rounds to 20 ms, longer than a frame.
let position = running ? 0 : LENGTH;
time.max = LENGTH;
const show = () => {{
  time.value = position;
  draw(position);
  by("play").textContent = running ? "Pause" : "Play";
}};
// Stop just before the next step begins, with the present one finished.
const steps = [0, ...SAYS.slice(1).map(([at]) => at - 0.02), LENGTH];
const jump = (way) => {{
  running = false;
  position = way > 0 ? steps.find((s) => s > position + 0.01) ?? LENGTH
                     : steps.findLast((s) => s < position - 0.01) ?? 0;
  show();
}};
by("play").onclick = () => {{
  running = !running;
  last = undefined;
  if (running && position >= LENGTH) position = 0;
  show();
}};
by("next").onclick = () => jump(1);
by("back").onclick = () => jump(-1);
time.oninput = () => {{ running = false; position = Number(time.value); show(); }};
function turn(now) {{
  if (running && !globalThis.still) {{
    position = (position + (now - (last ?? now)) / 1000) % LENGTH;
    last = now;
    show();
  }}
  requestAnimationFrame(turn);
}}
show(); requestAnimationFrame(turn);
</script>
</html>
""")


if __name__ == "__main__":
    if sys.argv[1:] == ["page"]:
        page()
    else:
        architecture()
        simulation()

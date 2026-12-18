"""Render the demo video from a real, timed recording of scripts/demo.sh.

    python scripts/video/render.py results/demo-recording.json <images-dir> docs/demo

Terminal text and its order come verbatim from the recording. Long idle gaps
(compiling, network) are shortened for viewing, and the on-screen clock shows
the real elapsed time. Report and chart frames are screenshots of the files
that the same run wrote. Writes <out>.mp4 and <out>.gif.
"""
import json, re, subprocess, sys
from PIL import Image, ImageDraw, ImageFont
import imageio_ffmpeg

REC, IMG, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
W, H, FPS = 1280, 720, 25
BG, PANEL, BAR = (13, 17, 23), (22, 27, 34), (48, 54, 61)
FG, DIM, CYAN, GREEN, RED, ORANGE, YELLOW, PURPLE = (201, 209, 217), (125, 133, 144), (95, 215, 255), (63, 185, 80), (248, 81, 73), (255, 140, 60), (227, 179, 65), (188, 140, 255)
F = "C:/Windows/Fonts/"
mono = ImageFont.truetype(F + "CascadiaMono.ttf", 14)
monob = ImageFont.truetype(F + "CascadiaMono.ttf", 14)
mono.set_variation_by_name("Regular")
monob.set_variation_by_name("Bold")
ui, uib = ImageFont.truetype(F + "segoeui.ttf", 18), ImageFont.truetype(F + "segoeuib.ttf", 18)
uismall = ImageFont.truetype(F + "segoeui.ttf", 14)
big, huge = ImageFont.truetype(F + "segoeuib.ttf", 34), ImageFont.truetype(F + "segoeuib.ttf", 54)

rec = json.load(open(REC, encoding="utf-8"))
ANSI = re.compile(r"\x1b\[[0-9;]*m")

CAPTIONS = {
    "1/7": ("Build", "pqscan, pqhs and pqbench from source: Go 1.27.5, standard library only"),
    "2/7": ("Test suite", "KEM round trips, MITM and downgrade attacks, tampered records, report writers, benchmarks"),
    "3/7": ("Scanner accuracy", "Hand-written labelled corpus: the only non-real-world input, used only to measure accuracy"),
    "4/7": ("Real repository", "Real data: a fresh shallow clone of github.com/jpadilla/pyjwt, scanned as text"),
    "5/7": ("Real endpoints", "Real data: live TLS probes of cloudflare.com, www.google.com, github.com and SSH github.com:22"),
    "6/7": ("Hybrid channel", "Real handshake between two processes, fresh ML-DSA-65 key; a classical-only client is refused"),
    "7/7": ("Benchmark", "Real handshakes: loopback, live Cloudflare & Google over the internet, real OpenSSL 3.5.3"),
}


def color_for(line):
    s = line.strip()
    if s.startswith("━━"):
        return CYAN, True
    if s.startswith("Done."):
        return GREEN, True
    if s.startswith("critical"):
        return RED, False
    if s.startswith("high"):
        return ORANGE, False
    if s.startswith("medium"):
        return YELLOW, False
    if s.startswith(("ok ", "ok\t", "PASS", "--- PASS", "handshake ok", "refused as expected")):
        return GREEN, False
    if s.startswith(("error:", "FAIL")):
        return RED, False
    if s.startswith(("wrote", "…", "pqscan 1.0.0")):
        return DIM, False
    if "post-quantum:" in s or "X25519MLKEM768 (hybrid" in s:
        return PURPLE, False
    if s.startswith(("TLS 1.3", "Real servers", "KEM operations", "OpenSSL interop", "pqhs demo")):
        return (255, 255, 255), True
    return FG, False


# ---- timeline: real arrival times, idle gaps capped for viewing -------------
CAP, HOLD = 0.8, 1.6
events, v, prev = [], 0.0, 0.0
for t, line in rec["lines"]:
    if line is None:
        break
    v += min(t - prev, CAP)
    prev = t
    plain = ANSI.sub("", line).expandtabs(8)
    if plain.startswith("━━"):
        v += HOLD * 0.5
    events.append((v, t, plain))
    if plain.startswith("━━"):
        v += HOLD * 0.5
TERM_END = v + 3.0

ff = imageio_ffmpeg.get_ffmpeg_exe()
mp4 = OUT + ".mp4"
enc = subprocess.Popen([ff, "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}", "-r", str(FPS),
                        "-i", "-", "-c:v", "libx264", "-preset", "slow", "-crf", "22", "-pix_fmt", "yuv420p", "-movflags", "+faststart", mp4],
                       stdin=subprocess.PIPE)


def emit(img, seconds=None, frames=None):
    n = frames if frames is not None else max(1, round(seconds * FPS))
    b = img.tobytes()
    for _ in range(n):
        enc.stdin.write(b)


def window(title, right=""):
    im = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(im)
    d.rectangle([0, 0, W, 34], fill=PANEL)
    d.line([0, 34, W, 34], fill=BAR)
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([14 + i * 20, 11, 26 + i * 20, 23], fill=c)
    d.text((86, 8), title, font=uismall, fill=DIM)
    if right:
        d.text((W - 16 - d.textlength(right, font=uismall), 8), right, font=uismall, fill=DIM)
    return im, d


def caption(d, head, text, extra=""):
    d.rectangle([0, H - 64, W, H], fill=PANEL)
    d.line([0, H - 64, W, H - 64], fill=BAR)
    d.rectangle([0, H - 64, 6, H], fill=CYAN)
    d.text((22, H - 58), head, font=uib, fill=(255, 255, 255))
    d.text((22, H - 33), text, font=uismall, fill=FG)
    if extra:
        d.text((W - 22 - d.textlength(extra, font=uismall), H - 33), extra, font=uismall, fill=DIM)


def fade(a, b, secs=0.5):
    n = int(secs * FPS)
    for i in range(n):
        emit(Image.blend(a, b, (i + 1) / n), frames=1)


def card(lines, sub=None):
    im = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(im)
    y = H // 2 - 70
    for txt, font, col in lines:
        d.text(((W - d.textlength(txt, font=font)) / 2, y), txt, font=font, fill=col)
        y += font.size + 22
    if sub:
        d.text(((W - d.textlength(sub, font=uismall)) / 2, H - 70), sub, font=uismall, fill=DIM)
    return im


# ---- 1. title --------------------------------------------------------------
title = card([("pqc-migrate", huge, (255, 255, 255)),
              ("post-quantum crypto migration toolkit", big, CYAN),
              ("scan code, certificates, TLS & SSH  ·  hybrid X25519 + ML-KEM-768  ·  real benchmarks", ui, FG)],
             f"Everything in this video is a real, unedited run of scripts/demo.sh, recorded {rec['recorded']}. Idle waits are shortened; the clock shows real time.")
emit(title, 4.5)

# ---- 2. terminal replay ----------------------------------------------------
LH, TOP, LEFT = 18, 46, 18
rows = (H - 64 - TOP - 8) // LH
cmd = "$ bash scripts/demo.sh"
shown, step, last = [], "1/7", None
for i in range(len(cmd) + 1):  # type the command
    im, d = window("bash — pqc-migrate", "real time 00:00.0")
    d.text((LEFT, TOP), cmd[:i] + "▌", font=monob, fill=GREEN)
    caption(d, "Start", "One script runs the whole toolkit against real targets")
    emit(im, frames=2)
if last is None:
    fade(im, im, 0.4)

ei, nframes = 0, int(TERM_END * FPS)
for f in range(nframes):
    vt = f / FPS
    while ei < len(events) and events[ei][0] <= vt:
        _, real, plain = events[ei]
        shown.append(plain)
        m = re.match(r"━━ (\d/7)", plain)
        if m:
            step = m.group(1)
        ei += 1
    real_now = events[ei - 1][1] if ei else 0.0
    im, d = window("bash — pqc-migrate", f"real time {int(real_now // 60):02d}:{real_now % 60:04.1f}   ·   recorded {rec['recorded']}")
    lines = [cmd] + shown
    view = lines[-rows:]
    for r, ln in enumerate(view):
        col, bold = (GREEN, True) if ln == cmd else color_for(ln)
        if len(ln) > 148:
            ln = ln[:147] + "…"
        d.text((LEFT, TOP + r * LH), ln, font=monob if bold else mono, fill=col)
    if ei < len(events) and (f // 12) % 2 == 0:
        d.text((LEFT, TOP + min(len(view), rows - 1) * LH + (LH if len(view) < rows else 0)), "▌", font=mono, fill=DIM)
    head, text = CAPTIONS.get(step, ("", ""))
    caption(d, f"Step {step} · {head}", text)
    emit(im, frames=1)
last = im

# ---- 3. reports and charts written by this run -----------------------------
def content_height(img):
    """Last row that is not plain page background (headless screenshots are taller than the page)."""
    px = img.load()
    bg = px[img.width - 2, img.height - 2]
    for y in range(img.height - 1, 0, -4):
        if any(sum(abs(a - b) for a, b in zip(px[x, y], bg)) > 30 for x in range(0, img.width, 8)):
            return min(img.height, y + 40)
    return img.height


def scroll_image(path, head, text, secs, crop_h=None):
    global last
    src = Image.open(path).convert("RGB")
    src = src.crop((0, 0, src.width, crop_h or content_height(src)))
    view_h = H - 64 - 35
    if src.width != W:
        src = src.resize((W, round(src.height * W / src.width)), Image.LANCZOS)
    span = max(0, src.height - view_h)
    n = int(secs * FPS)
    first = None
    for i in range(n):
        p = i / max(1, n - 1)
        p = 0 if p < 0.12 else 1 if p > 0.88 else (p - 0.12) / 0.76
        p = p * p * (3 - 2 * p)
        y = round(span * p)
        im, d = window(head)
        im.paste(src.crop((0, y, W, y + view_h)), (0, 35))
        caption(d, head, text)
        if first is None:
            first = im
            fade(last, first, 0.5)
        emit(im, frames=1)
    last = im


def chart(path, crop_h, head, text, secs):
    global last
    src = Image.open(path).convert("RGB").crop((0, 0, 1000, crop_h))
    px = src.load()
    corners = [(x, y) for x in range(14) for y in range(14)]
    for cx, cy in corners:
        for x, y in ((cx, cy), (src.width - 1 - cx, cy), (cx, src.height - 1 - cy), (src.width - 1 - cx, src.height - 1 - cy)):
            if min(px[x, y]) > 200:  # page background showing through the rounded corners
                px[x, y] = BG
    scale = min(1180 / src.width, (H - 64 - 70) / src.height)
    src = src.resize((round(src.width * scale), round(src.height * scale)), Image.LANCZOS)
    im, d = window(head)
    im.paste(src, ((W - src.width) // 2, 35 + (H - 64 - 35 - src.height) // 2))
    caption(d, head, text)
    fade(last, im, 0.5)
    emit(im, secs)
    last = im


fade(last, card([("What that run wrote", big, (255, 255, 255)),
                 ("the HTML migration reports and benchmark charts from the same run", ui, FG)]), 0.5)
emit(card([("What that run wrote", big, (255, 255, 255)),
           ("the HTML migration reports and benchmark charts from the same run", ui, FG)]), 1.8)
last = card([("What that run wrote", big, (255, 255, 255)),
             ("the HTML migration reports and benchmark charts from the same run", ui, FG)])
scroll_image(f"{IMG}/endpoints.png", "out/demo/endpoints.html", "Migration report for the live endpoints: readiness score, PQ groups, certificate chains, migration waves", 11)
scroll_image(f"{IMG}/repo.png", "out/demo/repo.html", "Migration report for the real pyjwt clone: every quantum-vulnerable use, ranked and filterable", 8)
chart(f"{IMG}/tls-bytes.png", 374, "Handshake size", "Hybrid key exchange adds ~2.3 kB; full post-quantum (ML-DSA) certificate chains add 10-20 kB", 4.5)
chart(f"{IMG}/tls-latency.png", 374, "Handshake latency (loopback)", "Real TLS 1.3 handshakes with certificate verification, measured on this machine", 4)
chart(f"{IMG}/internet.png", 218, "Real servers over the internet", "Interleaved X25519 vs X25519MLKEM768 handshakes against live Cloudflare and Google", 4.5)
chart(f"{IMG}/kem-cpu.png", 348, "Raw KEM cost", "ML-KEM-768 is cheaper than classical P-384 ECDH on one CPU core", 4)

end = card([("github.com/Funkevi/pqc-migrate", big, (255, 255, 255)),
            ("Raw outputs of every run are committed in results/", ui, FG),
            ("bash scripts/demo.sh   to reproduce", ui, GREEN)])
fade(last, end, 0.6)
emit(end, 4)
enc.stdin.close()
enc.wait()

# ---- GIF for inline README playback ----------------------------------------
gif = OUT + ".gif"
vf = "fps=6,scale=900:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=64:stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=5:diff_mode=rectangle"
subprocess.run([ff, "-y", "-loglevel", "error", "-i", mp4, "-vf", vf, gif], check=True)
print("wrote", mp4, "and", gif)

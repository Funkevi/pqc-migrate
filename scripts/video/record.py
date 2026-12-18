"""Run scripts/demo.sh and record every output line with its real arrival time.

Output: a JSON list of [seconds_since_start, line_with_ansi]. The video is
rendered from this recording, so its terminal content and timings are real.
"""
import json, subprocess, sys, time

out = sys.argv[1]
t0 = time.monotonic()
p = subprocess.Popen(["bash", "scripts/demo.sh"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
rec = []
for raw in iter(p.stdout.readline, b""):
    line = raw.decode("utf-8", "replace").rstrip("\r\n")
    rec.append([round(time.monotonic() - t0, 3), line])
    sys.stdout.buffer.write(raw); sys.stdout.flush()
p.wait()
rec.append([round(time.monotonic() - t0, 3), None])
json.dump({"exit": p.returncode, "recorded": time.strftime("%Y-%m-%d %H:%M"), "lines": rec}, open(out, "w", encoding="utf-8"), ensure_ascii=False)

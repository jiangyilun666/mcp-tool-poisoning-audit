#!/usr/bin/env python3
"""Build video/audio.wav (narration + quiet synth bed) and captions from timeline.json + tts/."""
from __future__ import annotations

import json
import wave
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
SR = 48000
TL = json.loads((HERE / "timeline.json").read_text(encoding="utf-8"))
TOTAL = float(TL["total"])
N = int(round(TOTAL * SR)) + SR
rng = np.random.default_rng(20261220)


def read_wav(path: Path) -> tuple[np.ndarray, int]:
    w = wave.open(str(path), "rb")
    sr = w.getframerate()
    ch = w.getnchannels()
    sw = w.getsampwidth()
    raw = w.readframes(w.getnframes())
    w.close()
    if sw != 2:
        raise SystemExit(f"unexpected sample width in {path}")
    a = np.frombuffer(raw, dtype="<i2").astype(np.float32) / 32768.0
    if ch > 1:
        a = a.reshape(-1, ch).mean(axis=1)
    return a, sr


def resample(a: np.ndarray, sr: int, target: int = SR) -> np.ndarray:
    if sr == target:
        return a
    n = int(round(len(a) * target / sr))
    x = np.linspace(0, len(a) - 1, n)
    return np.interp(x, np.arange(len(a)), a).astype(np.float32)


def smooth_fade(a: np.ndarray, ms: float = 12.0) -> np.ndarray:
    k = max(1, int(SR * ms / 1000))
    if len(a) < 2 * k:
        return a
    a[:k] *= np.linspace(0, 1, k, dtype=np.float32)
    a[-k:] *= np.linspace(1, 0, k, dtype=np.float32)
    return a


# ------------------------------------------------------------------ narration
voice = np.zeros(N, dtype=np.float32)
for seg in TL["segments"]:
    a, sr = read_wav(HERE / "tts" / f"{seg['id']}.wav")
    a = resample(a, sr)
    peak = float(np.max(np.abs(a))) or 1.0
    a = a * (0.84 / peak)
    a = smooth_fade(a)
    i0 = int(round(seg["start"] * SR))
    i1 = min(N, i0 + len(a))
    voice[i0:i1] += a[: i1 - i0]

# ------------------------------------------------------------------ music bed
t = np.arange(N, dtype=np.float64) / SR
left = np.zeros(N, dtype=np.float64)
right = np.zeros(N, dtype=np.float64)

# slow chord progression, 14s each: Am - F - C - G
CHORDS = [
    (2, 55.00, [110.00, 164.81, 220.00, 261.63, 329.63]),
    (2, 43.65, [87.31, 130.81, 174.61, 220.00, 261.63]),
    (2, 65.41, [130.81, 196.00, 261.63, 329.63, 392.00]),
    (2, 49.00, [98.00, 146.83, 196.00, 246.94, 293.66]),
]
SEG_LEN = 14.0
nseg = int(TOTAL / SEG_LEN) + 2
for k in range(nseg):
    t0 = k * SEG_LEN - 2.0
    t1 = (k + 1) * SEG_LEN + 2.5
    i0 = max(0, int(t0 * SR)); i1 = min(N, int(t1 * SR))
    if i1 <= i0:
        continue
    tt = t[i0:i1]
    env = np.clip((tt - t0) / 4.0, 0, 1) * np.clip((t1 - tt) / 4.0, 0, 1)
    env = np.sin(env * np.pi / 2) ** 2
    _, root, freqs = CHORDS[k % len(CHORDS)]
    sig_l = np.zeros_like(tt); sig_r = np.zeros_like(tt)
    for j, f in enumerate(freqs):
        w = 1.0 / (1.0 + 0.5 * j)
        lfo = 0.72 + 0.28 * np.sin(2 * np.pi * (0.045 + 0.011 * j) * tt + j * 1.7)
        det = 0.0
        p1 = np.sin(2 * np.pi * f * (1 - 0.0012) * tt + j * 0.6)
        p2 = np.sin(2 * np.pi * f * (1 + 0.0012) * tt + j * 1.9)
        sig_l += w * lfo * (p1 * 0.62 + p2 * 0.38)
        sig_r += w * lfo * (p1 * 0.38 + p2 * 0.62)
    sub = np.sin(2 * np.pi * root * tt) * (0.75 + 0.25 * np.sin(2 * np.pi * 0.08 * tt))
    sig_l += 0.8 * sub; sig_r += 0.8 * sub
    left[i0:i1] += sig_l * env * 0.052
    right[i0:i1] += sig_r * env * 0.052

# airy shimmer + soft ticks
shimmer = rng.standard_normal(N)
shimmer = np.convolve(shimmer, np.ones(48) / 48, mode="same") * 0.018
shimmer *= 0.55 + 0.45 * np.sin(2 * np.pi * 0.05 * t + 0.4)
left += shimmer; right += np.roll(shimmer, 211) * 0.9

for k in range(int(TOTAL / 2.0) + 1):
    i0 = int(k * 2.0 * SR)
    n = int(0.09 * SR)
    if i0 + n >= N:
        break
    tt = np.arange(n) / SR
    tick = np.sin(2 * np.pi * 82.0 * tt * np.exp(-tt * 14)) * np.exp(-tt * 26) * 0.028
    left[i0:i0 + n] += tick; right[i0:i0 + n] += tick * 0.92

# duck bed under narration + global fades
# moving average via cumsum (O(N)) — a plain np.convolve with a 12k kernel is far too slow
k = int(0.25 * SR)
cs = np.cumsum(np.abs(voice), dtype=np.float64)
cs = np.concatenate([[0.0], cs])
sm = (cs[k:] - cs[:-k]) / k
voice_env = np.empty(N, dtype=np.float32)
voice_env[: len(sm)] = sm[: N]
voice_env[len(sm):] = sm[-1] if len(sm) else 0.0
# smooth the tail again cheaply
cs2 = np.cumsum(voice_env.astype(np.float64)); cs2 = np.concatenate([[0.0], cs2])
sm2 = (cs2[k:] - cs2[:-k]) / k
voice_env[: len(sm2)] = sm2[: N]; voice_env[len(sm2):] = sm2[-1] if len(sm2) else 0.0
duck = 1.0 - 0.45 * np.clip(voice_env / 0.25, 0, 1)
left *= duck; right *= duck
fade_in = np.clip(t / 1.2, 0, 1); fade_out = np.clip((TOTAL - t) / 2.6, 0, 1)
g = (fade_in * fade_out) ** 1.5
left *= g; right *= g

final_l = voice * 0.96 + left
final_r = voice * 0.96 + right
peak = max(float(np.max(np.abs(final_l))), float(np.max(np.abs(final_r)))) or 1.0
if peak > 0.95:
    final_l *= 0.95 / peak; final_r *= 0.95 / peak


def write_stereo(path: Path, l: np.ndarray, r: np.ndarray) -> None:
    data = np.empty((len(l), 2), dtype="<i2")
    data[:, 0] = np.clip(l, -1, 1) * 32767
    data[:, 1] = np.clip(r, -1, 1) * 32767
    w = wave.open(str(path), "wb")
    w.setnchannels(2); w.setsampwidth(2); w.setframerate(SR)
    w.writeframes(data.tobytes()); w.close()


write_stereo(HERE / "audio.wav", final_l, final_r)

# ------------------------------------------------------------------ captions
PUNCT = "，。；：、？！,.;:?!"
MAXC = 30


def chunks_for(text: str) -> list[str]:
    # split into sentence-ish pieces keeping punctuation
    parts, buf = [], ""
    for ch in text:
        buf += ch
        if ch in "。！？；":
            parts.append(buf); buf = ""
    if buf.strip():
        parts.append(buf)
    out: list[str] = []
    for part in parts:
        part = part.strip()
        while len(part) > MAXC:
            cut = -1
            for idx in range(min(len(part), MAXC), 6, -1):
                if part[idx - 1] in PUNCT:
                    cut = idx; break
            if cut < 0:
                cut = MAXC
            # never split an ASCII word/number in half (e.g. attestati|on)
            while cut > 10 and part[cut - 1].isascii() and part[cut - 1].isalnum() and cut < len(part) and part[cut].isascii() and part[cut].isalnum():
                cut -= 1
            out.append(part[:cut].strip()); part = part[cut:].strip()
        if part:
            out.append(part)
    # merge tiny trailing pieces when possible
    merged: list[str] = []
    for c in out:
        if merged and len(merged[-1]) + len(c) <= MAXC:
            merged[-1] += c
        else:
            merged.append(c)
    return merged


def ts_srt(x: float) -> str:
    x = max(0.0, x)
    h = int(x // 3600); m = int(x % 3600 // 60); s = int(x % 60); ms = int(round((x - int(x)) * 1000))
    if ms == 1000:
        s += 1; ms = 0
    return f"{h:02d}:{m:02d}:{s:02d},{ms:03d}"


def ts_ass(x: float) -> str:
    x = max(0.0, x)
    h = int(x // 3600); m = int(x % 3600 // 60); s = x % 60
    return f"{h}:{m:02d}:{s:05.2f}"


srt_lines: list[str] = []
ass_lines: list[str] = []
idx = 0
for seg in TL["segments"]:
    chunks = chunks_for(seg["text"])
    total_chars = sum(len(c) for c in chunks) or 1
    acc = 0
    for c_i, c in enumerate(chunks):
        t0 = seg["start"] + seg["dur"] * (acc / total_chars)
        acc += len(c)
        t1 = seg["start"] + seg["dur"] * (acc / total_chars)
        if c_i == len(chunks) - 1:
            t1 = seg["end"] + 0.08
        t0 += 0.06
        idx += 1
        srt_lines += [str(idx), f"{ts_srt(t0)} --> {ts_srt(t1)}", c, ""]
        ass_lines.append(f"Dialogue: 0,{ts_ass(t0)},{ts_ass(t1)},Cap,,0,0,0,,{{\\fad(120,100)}}{c}")

(HERE / "captions.srt").write_text("\n".join(srt_lines), encoding="utf-8")
head = """[Script Info]
ScriptType: v4.00+
PlayResX: 1920
PlayResY: 1080
WrapStyle: 2
ScaledBorderAndShadow: yes

[V4+ Styles]
Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, Bold, Italic, Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, MarginL, MarginR, MarginV, Encoding
Style: Cap,Microsoft YaHei,44,&H00FFFFFF,&H000000FF,&H00101010,&H99000000,-1,0,0,0,100,100,0,0,1,2.4,0.6,2,80,80,56,1
Style: Mark,Microsoft YaHei,25,&H99FFFFFF,&H000000FF,&H00000000,&H00000000,0,0,0,0,100,100,0,0,1,0,0,7,64,0,74,1

[Events]
Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text
Dialogue: 0,0:00:01.20,0:00:11.80,Mark,,0,0,0,,在线 Demo：aetherj.xin/mcp-audit  ·  MCP 工具投毒检测 Demo
"""
(HERE / "captions.ass").write_text(head + "\n".join(ass_lines) + "\n", encoding="utf-8")
print("audio.wav", round(N / SR, 2), "s; captions:", idx, "lines; total:", TOTAL)

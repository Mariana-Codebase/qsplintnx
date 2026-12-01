#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Original ambient bed for the QSplintNX demo video, synthesised from scratch
with numpy and scipy. No samples or third-party audio are used.
D minor, 90 BPM, chords change every two bars. Sections follow the edit:
  0-19.0     problem   pad only
  19.0-43.2  idea      pad + sparse bell
  43.2-149.0 recorded  pad + soft arpeggio + low pulse
  149.0-167.7 numbers  pad + sparse bell
  167.7-end  close     pad resolves and fades
usage: make_music.py out.wav [duration]"""
import sys, wave
import numpy as np
from scipy.signal import fftconvolve, butter, sosfilt

SR = 48000
DUR = float(sys.argv[2]) if len(sys.argv) > 2 else 174.9
BEAT = 60 / 90
CHORD_LEN = 8 * BEAT
rng = np.random.default_rng(7)
N = int(DUR * SR)
t = np.arange(N) / SR


def hz(n):                     # MIDI note to Hz
    return 440.0 * 2 ** ((n - 69) / 12)


# i - VI - III - VII in D minor, voiced close and low
CHORDS = [
    (38, [50, 57, 64, 65]),    # Dm9:   D3 A3 E4 F4
    (34, [46, 53, 57, 62]),    # Bbmaj7: Bb2 F3 A3 D4
    (41, [53, 57, 60, 67]),    # Fadd9: F3 A3 C4 G4
    (36, [48, 55, 62, 64]),    # Cadd9: C3 G3 D4 E4
]
FINAL = (38, [50, 57, 62, 64, 69])   # Dsus2 open, for the close

SECTIONS = [(0, 19.0, "problem"), (19.0, 43.2, "idea"), (43.2, 149.0, "rec"),
            (149.0, 167.7, "numbers"), (167.7, DUR, "close")]


def section(x):
    for a, b, n in SECTIONS:
        if a <= x < b:
            return n
    return "close"


def smooth_env(start, length, att, rel):
    e = np.zeros(N)
    i0, i1 = int(start * SR), min(N, int((start + length) * SR))
    if i0 >= N:
        return e
    seg = np.arange(i1 - i0) / SR
    env = np.minimum(1, seg / att) * np.minimum(1, (length - seg) / rel)
    e[i0:i1] = np.clip(env, 0, 1) ** 1.5
    return e


def pad_voice(f, amp):
    """Warm additive tone: a few soft harmonics, two detuned copies, slow vibrato."""
    out = np.zeros(N)
    for det in (-0.0025, 0.0025):
        ph = 2 * np.pi * f * (1 + det) * t + 0.002 * np.sin(2 * np.pi * 0.21 * t + rng.random() * 6)
        for k, a in ((1, 1.0), (2, 0.35), (3, 0.12), (4, 0.05)):
            out += a * np.sin(k * ph + rng.random() * 6)
    return amp * out / 3


# --- pad and bass -------------------------------------------------------
pad = np.zeros(N)
bass = np.zeros(N)
n_chords = int(np.ceil(DUR / CHORD_LEN))
for i in range(n_chords):
    st = i * CHORD_LEN
    root, notes = CHORDS[i % 4]
    length = CHORD_LEN + 1.6
    if st >= 167.7 - CHORD_LEN / 2:              # resolve for the close
        root, notes = FINAL
        length = DUR - st + 1
    env = smooth_env(st, length, 1.8, 2.2)
    for n in notes:
        pad += env * pad_voice(hz(n), 0.22)
    benv = smooth_env(st, length, 0.6, 2.0)
    bass += benv * 0.30 * np.sin(2 * np.pi * hz(root) * t)
    if st >= 167.7 - CHORD_LEN / 2:
        break

# slow brightness swell so the pad breathes
lp = butter(2, 1800, "low", fs=SR, output="sos")
pad = sosfilt(lp, pad) * (0.85 + 0.15 * np.sin(2 * np.pi * t / 21))

# --- plucks: bell (sparse) and arpeggio (recorded part) ----------------
def pluck(f, start, amp, decay, pan):
    i0 = int(start * SR)
    L = int(min(decay * 6, DUR - start) * SR)
    if L <= 0:
        return None
    s = np.arange(L) / SR
    env = np.exp(-s / decay) * np.minimum(1, s / 0.004)
    y = (np.sin(2 * np.pi * f * s) + 0.25 * np.sin(2 * np.pi * 2 * f * s) * np.exp(-s / (decay / 2))
         + 0.08 * np.sin(2 * np.pi * 3.01 * f * s) * np.exp(-s / (decay / 4)))
    return i0, amp * env * y, pan


plucks = []
beat = 0
while beat * BEAT < DUR - 1:
    x = beat * BEAT
    sec = section(x)
    ci = int(x // CHORD_LEN) % 4
    root, notes = CHORDS[ci]
    top = [n + 12 for n in notes]
    if sec in ("idea", "numbers") and beat % 4 == 0:
        n = top[(beat // 4) % len(top)]
        plucks.append(pluck(hz(n), x, 0.10, 0.9, 0.3 if (beat // 4) % 2 else -0.3))
    if sec == "rec":
        for half in (0, 1):
            k = (beat * 2 + half)
            pattern = [0, 2, 1, 3, 2, 1, 3, 2]
            n = top[pattern[k % 8]]
            vel = 0.050 + 0.012 * (half == 0) + 0.006 * rng.random()
            plucks.append(pluck(hz(n), x + half * BEAT / 2, vel, 0.32, -0.35 if half else 0.35))
    beat += 1

# --- low pulse in the recorded part (soft, felt more than heard) -------
pulse = np.zeros(N)
beat = 0
while beat * BEAT < DUR:
    x = beat * BEAT
    if section(x) == "rec" and beat % 2 == 0:
        i0 = int(x * SR); L = int(0.5 * SR)
        s = np.arange(min(L, N - i0)) / SR
        f = 55 * (1 + 0.6 * np.exp(-s / 0.03))
        pulse[i0:i0 + len(s)] += 0.16 * np.exp(-s / 0.16) * np.sin(2 * np.pi * np.cumsum(f) / SR)
    beat += 1

# section fades for the layers that come and go
def ramp(a, b, fade=2.0):
    return np.clip(np.minimum((t - a) / fade + 1, (b - t) / fade + 1), 0, 1)

pulse *= ramp(43.2, 149.0)

# --- stereo mix and reverb ---------------------------------------------
Lc = pad * 0.9 + bass + pulse
Rc = pad * 0.9 + bass + pulse
# slight stereo width on the pad
d = int(0.011 * SR)
Rc[d:] = 0.75 * Rc[d:] + 0.25 * pad[:-d]
for p in plucks:
    if p is None:
        continue
    i0, y, pan = p
    i1 = min(N, i0 + len(y)); y = y[:i1 - i0]
    Lc[i0:i1] += y * np.sqrt((1 - pan) / 2) * 1.4
    Rc[i0:i1] += y * np.sqrt((1 + pan) / 2) * 1.4

ir_t = np.arange(int(3.2 * SR)) / SR
irL = rng.standard_normal(len(ir_t)) * np.exp(-ir_t / 0.75)
irR = rng.standard_normal(len(ir_t)) * np.exp(-ir_t / 0.75)
irL /= np.sqrt(np.sum(irL ** 2)); irR /= np.sqrt(np.sum(irR ** 2))
wetL = fftconvolve(Lc, irL)[:N]; wetR = fftconvolve(Rc, irR)[:N]
L = 0.7 * Lc + 0.45 * wetL
R = 0.7 * Rc + 0.45 * wetR

hp = butter(2, 35, "high", fs=SR, output="sos")
L, R = sosfilt(hp, L), sosfilt(hp, R)
master = np.minimum(1, t / 2.5) * np.clip((DUR - t) / 4.5, 0, 1)
L *= master; R *= master
peak = max(np.abs(L).max(), np.abs(R).max())
L, R = 0.8 * L / peak, 0.8 * R / peak

pcm = (np.stack([L, R], 1) * 32767).astype(np.int16)
with wave.open(sys.argv[1], "wb") as w:
    w.setnchannels(2); w.setsampwidth(2); w.setframerate(SR)
    w.writeframes(pcm.tobytes())
print("wrote", sys.argv[1], round(DUR, 2), "s")

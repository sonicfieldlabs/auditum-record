#!/usr/bin/env python3
"""Deterministic showcase demo generator for Auditum Record (v1.0-draft3 / 0.3.0).

Synthesizes pleasant, audible 8-10s 16-bit 22.05 kHz mono PCM audio using Python
stdlib DSP only, builds five curated `.auditum` showcase archives plus two Tier 2
`auditum.collection/1` JSON documents and `demos-index.json`, and self-verifies
every output with `auditum.verify(..., verify_signatures=True)` and
`auditum.validate_collection()`.

Usage (requires optional `cryptography` for Ed25519 demo-04):
    packages/auditum-py/.venv/bin/python demos/generate_demos.py
"""

from __future__ import annotations

import hashlib
import io
import json
import math
import random
import struct
import sys
import tempfile
import wave
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
PY_SRC = REPO_ROOT / "packages" / "auditum-py" / "src"
if str(PY_SRC) not in sys.path:
    sys.path.insert(0, str(PY_SRC))

import auditum as a  # noqa: E402
from auditum.container import MANIFEST_NAME, load_container  # noqa: E402
from auditum.dag import _sync_bundle_metadata  # noqa: E402
from auditum.graph import snapshot_digest  # noqa: E402

DEMOS_DIR = Path(__file__).resolve().parent
SPEC_REV = "1.0.0-draft3"
SAMPLE_RATE = 22050

# RFC 8032 Section 7.1 TEST 1 deterministic public test seed (NEVER use in production).
TEST_ED25519_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
)
TEST_SIGNER_LABEL = "Auditum Showcase Custody Key (RFC 8032 Public Test Vector)"
DEMO_TSA_URI = "https://tsa.example.org/rfc3161"


# =============================================================================
# Pure-stdlib deterministic DSP synthesizers (22.05 kHz 16-bit mono PCM)
# =============================================================================


def _smooth_env(t: float, dur: float, attack: float = 0.02, release: float = 0.08) -> float:
    if t < 0.0 or t >= dur:
        return 0.0
    a_gain = min(1.0, t / max(1e-6, attack))
    r_gain = min(1.0, (dur - t) / max(1e-6, release))
    # Raised-cosine smoothing on edges
    if a_gain < 1.0:
        a_gain = 0.5 - 0.5 * math.cos(math.pi * a_gain)
    if r_gain < 1.0:
        r_gain = 0.5 - 0.5 * math.cos(math.pi * r_gain)
    return a_gain * r_gain


def _normalize_and_encode_wav(samples: list[float], sr: int = SAMPLE_RATE, peak: float = 0.84) -> bytes:
    max_abs = max((abs(x) for x in samples), default=1.0)
    scale = (peak / max_abs) if max_abs > 1e-9 else 1.0
    n = len(samples)
    fade_n = min(int(sr * 0.04), n // 4)
    pcm = bytearray(n * 2)
    for i, x in enumerate(samples):
        g = scale
        if i < fade_n:
            g *= 0.5 - 0.5 * math.cos(math.pi * i / fade_n)
        elif i >= n - fade_n:
            g *= 0.5 - 0.5 * math.cos(math.pi * (n - 1 - i) / fade_n)
        v = max(-1.0, min(1.0, x * g))
        struct.pack_into("<h", pcm, i * 2, int(round(v * 32767.0)))
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(bytes(pcm))
    return buf.getvalue()


def _add_fm_bird_syllable(
    buf: list[float],
    sr: int,
    start_s: float,
    dur_s: float,
    f_start: float,
    f_end: float,
    vib_hz: float,
    vib_depth_hz: float,
    amp: float,
    overtone_amp: float = 0.22,
) -> None:
    i0 = max(0, int(start_s * sr))
    i1 = min(len(buf), int((start_s + dur_s) * sr))
    phase = 0.0
    phase2 = 0.0
    inv_sr = 1.0 / sr
    for i in range(i0, i1):
        t = (i - i0) * inv_sr
        u = t / max(1e-6, dur_s)
        # Smooth glide + gentle FM vibrato
        freq = f_start + (f_end - f_start) * (0.5 - 0.5 * math.cos(math.pi * u))
        freq += vib_depth_hz * math.sin(2.0 * math.pi * vib_hz * t)
        phase += 2.0 * math.pi * freq * inv_sr
        phase2 += 4.0 * math.pi * freq * inv_sr
        env = _smooth_env(t, dur_s, attack=min(0.03, dur_s * 0.2), release=min(0.06, dur_s * 0.35))
        buf[i] += amp * env * (math.sin(phase) + overtone_amp * math.sin(phase2))


def synth_dawn_chorus_10s() -> tuple[list[float], bytes]:
    """Demo 01: 10.0s Andean cloud-forest dawn chorus (soft wind bed + musical FM calls)."""
    sr = SAMPLE_RATE
    dur = 10.0
    n = int(sr * dur)
    buf = [0.0] * n
    rng = random.Random(2026122801)

    # Gentle filtered breeze & distant morning resonance
    lp1 = 0.0
    lp2 = 0.0
    for i in range(n):
        t = i / sr
        w = rng.uniform(-1.0, 1.0)
        lp1 = 0.965 * lp1 + 0.035 * w
        lp2 = 0.92 * lp2 + 0.08 * lp1
        breeze_mod = 0.65 + 0.35 * math.sin(2.0 * math.pi * 0.14 * t + 0.4)
        # Soft morning harmonic air
        air = (
            0.035 * math.sin(2.0 * math.pi * 196.0 * t)
            + 0.022 * math.sin(2.0 * math.pi * 293.66 * t + 0.7)
            + 0.015 * math.sin(2.0 * math.pi * 392.0 * t + 1.1)
        ) * (0.7 + 0.3 * math.sin(2.0 * math.pi * 0.11 * t))
        buf[i] = 0.22 * breeze_mod * lp2 + air

    # Aperture 1 (0.9s - 2.3s): Ascending warbling thrush-like FM motif
    _add_fm_bird_syllable(buf, sr, 0.92, 0.34, 2350.0, 3150.0, 18.0, 95.0, 0.34)
    _add_fm_bird_syllable(buf, sr, 1.32, 0.28, 3050.0, 3580.0, 22.0, 80.0, 0.32)
    _add_fm_bird_syllable(buf, sr, 1.68, 0.56, 3420.0, 2680.0, 14.0, 110.0, 0.36)

    # Aperture 2 (3.6s - 5.4s): Rhythmic 3-note montane call + softer echo response
    _add_fm_bird_syllable(buf, sr, 3.65, 0.30, 1880.0, 2120.0, 9.0, 35.0, 0.38, overtone_amp=0.14)
    _add_fm_bird_syllable(buf, sr, 4.05, 0.38, 2560.0, 2040.0, 11.0, 45.0, 0.40, overtone_amp=0.14)
    _add_fm_bird_syllable(buf, sr, 4.62, 0.26, 1920.0, 2180.0, 8.0, 28.0, 0.20, overtone_amp=0.10)
    _add_fm_bird_syllable(buf, sr, 4.96, 0.36, 2520.0, 2080.0, 10.0, 35.0, 0.22, overtone_amp=0.10)

    # Aperture 3 (6.4s - 8.6s): Overlapping canopy duet (disputed single-species window)
    # Voice A: sustained flute-like lower whistle (~1.58 kHz -> 1.72 kHz -> 1.54 kHz)
    _add_fm_bird_syllable(buf, sr, 6.45, 1.15, 1560.0, 1720.0, 5.5, 22.0, 0.32, overtone_amp=0.08)
    _add_fm_bird_syllable(buf, sr, 7.68, 0.85, 1700.0, 1520.0, 5.0, 18.0, 0.28, overtone_amp=0.08)
    # Voice B: brisk upper harmonic chirps (3.2 - 4.3 kHz) overlapping Voice A
    _add_fm_bird_syllable(buf, sr, 6.72, 0.24, 3250.0, 4180.0, 26.0, 120.0, 0.30, overtone_amp=0.18)
    _add_fm_bird_syllable(buf, sr, 7.06, 0.26, 4050.0, 3420.0, 24.0, 100.0, 0.31, overtone_amp=0.18)
    _add_fm_bird_syllable(buf, sr, 7.45, 0.30, 3380.0, 4340.0, 28.0, 130.0, 0.33, overtone_amp=0.16)
    _add_fm_bird_syllable(buf, sr, 8.02, 0.44, 4120.0, 3180.0, 20.0, 95.0, 0.27, overtone_amp=0.14)

    return buf, _normalize_and_encode_wav(buf, sr)


def synth_metallic_acoulogy_10s() -> tuple[list[float], bytes]:
    """Demo 02: 10.0s resonant metallic strike + bowed harmonic wash + second tap."""
    sr = SAMPLE_RATE
    dur = 10.0
    n = int(sr * dur)
    buf = [0.0] * n
    rng = random.Random(2026122802)

    # Inharmonic metallic partial series (ratio, amp, decay_tau_s, beat_hz)
    partials = [
        (185.0, 0.34, 4.6, 0.45),
        (312.4, 0.26, 3.8, 0.82),
        (511.7, 0.21, 3.1, 1.35),
        (796.2, 0.17, 2.4, 1.90),
        (1184.5, 0.13, 1.7, 2.65),
        (1732.0, 0.09, 1.15, 3.40),
        (2418.0, 0.06, 0.72, 4.20),
        (3380.0, 0.04, 0.45, 5.10),
    ]

    # Strike 1 at t = 0.40s
    t1_idx = int(0.40 * sr)
    # Strike 2 (softer upper-partial mallet tap) at t = 6.20s
    t2_idx = int(6.20 * sr)

    hp_prev = 0.0
    for i in range(n):
        t = i / sr
        acc = 0.0

        # Metallic strike 1
        if i >= t1_idx:
            dt1 = (i - t1_idx) / sr
            att1 = 1.0 - math.exp(-dt1 / 0.004)
            # Short metallic transient ping
            if dt1 < 0.06:
                nv = rng.uniform(-1.0, 1.0)
                hp = nv - 0.88 * hp_prev
                hp_prev = nv
                acc += 0.24 * math.exp(-dt1 / 0.012) * hp
            for f0, a0, tau, beat in partials:
                env = att1 * math.exp(-dt1 / tau)
                if env > 1e-4:
                    shimmer = 0.85 + 0.15 * math.cos(2.0 * math.pi * beat * dt1)
                    acc += a0 * env * shimmer * math.sin(2.0 * math.pi * f0 * dt1)

        # Bowed/excited harmonic wash (2.6s - 8.8s) with gentle allure (LFO modulation)
        if 2.6 <= t <= 8.9:
            wt = t - 2.6
            w_env = _smooth_env(wt, 6.3, attack=1.45, release=1.85)
            allure = 0.82 + 0.18 * math.sin(2.0 * math.pi * 0.78 * wt)
            wash = (
                0.22 * math.sin(2.0 * math.pi * 185.0 * t)
                + 0.18 * math.sin(2.0 * math.pi * 277.5 * t + 0.3 * math.sin(2.0 * math.pi * 0.4 * t))
                + 0.14 * math.sin(2.0 * math.pi * 370.0 * t + 0.5)
                + 0.11 * math.sin(2.0 * math.pi * 555.0 * t + 0.9)
                + 0.08 * math.sin(2.0 * math.pi * 740.0 * t + 0.2 * math.sin(2.0 * math.pi * 1.1 * t))
                + 0.05 * math.sin(2.0 * math.pi * 1110.0 * t)
            )
            acc += w_env * allure * wash

        # Strike 2 (softer crystalline re-excitation at 6.20s)
        if i >= t2_idx:
            dt2 = (i - t2_idx) / sr
            att2 = 1.0 - math.exp(-dt2 / 0.005)
            for idx_p, (f0, a0, tau, beat) in enumerate(partials[2:]):
                env = att2 * math.exp(-dt2 / (tau * 0.85))
                if env > 1e-4:
                    shimmer = 0.86 + 0.14 * math.cos(2.0 * math.pi * beat * dt2)
                    acc += (0.72 * a0) * env * shimmer * math.sin(2.0 * math.pi * (f0 * 1.06) * dt2)

        buf[i] = acc

    return buf, _normalize_and_encode_wav(buf, sr)


def synth_tonal_bells_8s() -> tuple[list[float], bytes]:
    """Demo 03: 8.0s warm D-major pentatonic harmonic bell sequence."""
    sr = SAMPLE_RATE
    dur = 8.0
    n = int(sr * dur)
    buf = [0.0] * n

    # Warm pentatonic bell notes: (start_s, freq_hz, amp, decay_s)
    notes = [
        (0.25, 293.66, 0.36, 2.4),  # D4
        (1.15, 369.99, 0.33, 2.2),  # F#4
        (2.05, 440.00, 0.34, 2.3),  # A4
        (2.95, 493.88, 0.31, 2.1),  # B4
        (3.85, 587.33, 0.35, 2.5),  # D5
        (4.85, 440.00, 0.30, 2.1),  # A4
        (5.70, 329.63, 0.31, 2.0),  # E4
        (6.40, 293.66, 0.38, 1.5),  # D4 resolve
    ]
    bell_overtones = [
        (1.0, 1.0, 1.0),
        (2.0, 0.44, 0.72),
        (2.996, 0.22, 0.50),
        (4.01, 0.11, 0.34),
        (5.40, 0.05, 0.20),
    ]

    for start_s, f0, amp, tau in notes:
        i0 = int(start_s * sr)
        i1 = min(n, int((start_s + tau * 2.8) * sr))
        for i in range(i0, i1):
            dt = (i - i0) / sr
            att = 1.0 - math.exp(-dt / 0.008)
            val = 0.0
            for ratio, oamp, tscale in bell_overtones:
                env = att * math.exp(-dt / (tau * tscale))
                val += oamp * env * math.sin(2.0 * math.pi * f0 * ratio * dt)
            # Soft beating warmth
            val *= 0.94 + 0.06 * math.sin(2.0 * math.pi * 1.4 * dt)
            buf[i] += amp * val

    return buf, _normalize_and_encode_wav(buf, sr)


def synth_calibration_custody_8s() -> tuple[list[float], bytes]:
    """Demo 04: 8.0s acoustic calibration tone + rhythmic speech-free cadence pulses."""
    sr = SAMPLE_RATE
    dur = 8.0
    n = int(sr * dur)
    buf = [0.0] * n

    # 1. Opening 1 kHz alignment pip (0.20s - 0.65s)
    for i in range(int(0.20 * sr), int(0.65 * sr)):
        t = (i - int(0.20 * sr)) / sr
        env = _smooth_env(t, 0.45, attack=0.015, release=0.03)
        buf[i] += 0.38 * env * math.sin(2.0 * math.pi * 1000.0 * t)

    # 2. Clean 440 Hz reference calibration tone with soft 2nd harmonic (1.00s - 2.60s)
    for i in range(int(1.00 * sr), int(2.60 * sr)):
        t = (i - int(1.00 * sr)) / sr
        env = _smooth_env(t, 1.60, attack=0.05, release=0.08)
        buf[i] += 0.42 * env * (
            math.sin(2.0 * math.pi * 440.0 * t) + 0.08 * math.sin(2.0 * math.pi * 880.0 * t)
        )

    # 3. Rhythmic spoken-cadence harmonic test pulses (3.10s - 6.60s, non-speech)
    cadence = [
        (3.15, 0.24, 330.0),
        (3.52, 0.18, 392.0),
        (3.84, 0.34, 440.0),
        (4.42, 0.22, 392.0),
        (4.78, 0.20, 330.0),
        (5.12, 0.36, 493.88),
        (5.72, 0.24, 440.0),
        (6.10, 0.38, 392.0),
    ]
    for start_s, dur_s, freq in cadence:
        i0 = int(start_s * sr)
        i1 = min(n, int((start_s + dur_s) * sr))
        for i in range(i0, i1):
            t = (i - i0) / sr
            env = _smooth_env(t, dur_s, attack=0.025, release=0.05)
            tone = (
                0.65 * math.sin(2.0 * math.pi * freq * t)
                + 0.25 * math.sin(2.0 * math.pi * (freq * 2.0) * t)
                + 0.10 * math.sin(2.0 * math.pi * (freq * 3.0) * t)
            )
            buf[i] += 0.40 * env * tone

    # 4. Closing custody chime (6.95s - 7.75s)
    for i in range(int(6.95 * sr), int(7.75 * sr)):
        t = (i - int(6.95 * sr)) / sr
        env = _smooth_env(t, 0.80, attack=0.012, release=0.22) * math.exp(-t / 0.45)
        buf[i] += 0.38 * env * (
            math.sin(2.0 * math.pi * 523.25 * t)
            + 0.45 * math.sin(2.0 * math.pi * 783.99 * t)
            + 0.20 * math.sin(2.0 * math.pi * 1046.5 * t)
        )

    return buf, _normalize_and_encode_wav(buf, sr)


# =============================================================================
# Pure-stdlib feature extractors (spectral tensor, binary state code, 512d L2)
# =============================================================================


def compute_quantized_spectral_tensor_and_state(
    samples: list[float],
    sr: int = SAMPLE_RATE,
    n_frames: int = 120,
    n_bins: int = 48,
) -> tuple[bytes, bytes, dict[str, Any]]:
    """Compute real [120, 48] uint8 log-frequency spectral tensor + 8B/frame binary_code."""
    n = len(samples)
    hop = max(1, n // n_frames)
    win = 256
    hann = [0.5 - 0.5 * math.cos(2.0 * math.pi * k / (win - 1)) for k in range(win)]

    # 48 log-spaced bins from 120 Hz to 8800 Hz
    fmin = 120.0
    fmax = 8800.0
    freqs = [fmin * ((fmax / fmin) ** (b / (n_bins - 1))) for b in range(n_bins)]
    coeffs = [2.0 * math.cos(2.0 * math.pi * f / sr) for f in freqs]

    spec_u8 = bytearray(n_frames * n_bins)
    state_bin = bytearray(n_frames * 8)

    prev_rms = 1e-6
    prev_bins = [0.0] * n_bins
    peak_frame_rms = 0.0
    peak_frame_idx = 0

    for fi in range(n_frames):
        start = min(n - win, fi * hop)
        frame = [samples[start + k] * hann[k] for k in range(win)]
        rms = math.sqrt(sum(x * x for x in frame) / win)
        if rms > peak_frame_rms:
            peak_frame_rms = rms
            peak_frame_idx = fi

        weighted_bin_sum = 0.0
        mag_sum = 1e-9
        flux = 0.0
        row_offset = fi * n_bins
        cur_bins = [0.0] * n_bins

        for b in range(n_bins):
            c = coeffs[b]
            s1 = 0.0
            s2 = 0.0
            for x in frame:
                s0 = x + c * s1 - s2
                s2 = s1
                s1 = s0
            power = max(1e-12, s1 * s1 + s2 * s2 - c * s1 * s2)
            mag = math.sqrt(power) / (win * 0.5)
            cur_bins[b] = mag
            db = 20.0 * math.log10(max(1e-4, mag))  # [-80, 0] dBFS
            q = int(round((max(-80.0, min(0.0, db)) + 80.0) * (255.0 / 80.0)))
            spec_u8[row_offset + b] = max(0, min(255, q))
            weighted_bin_sum += b * mag
            mag_sum += mag
            diff = mag - prev_bins[b]
            if diff > 0.0:
                flux += diff

        onset_flag = 1 if (rms > 0.05 and (rms / max(1e-5, prev_rms)) > 1.8) else 0
        sustain_flag = 1 if (rms > 0.04 and onset_flag == 0) else 0
        flags = (onset_flag & 1) | ((sustain_flag & 1) << 1)
        rms_u16 = max(0, min(65535, int(round(min(1.0, rms * 2.5) * 65535))))
        centroid_u16 = max(0, min(n_bins - 1, int(round(weighted_bin_sum / mag_sum))))
        flux_u16 = max(0, min(65535, int(round(min(1.0, flux * 2.0) * 65535))))
        struct.pack_into("<HHHH", state_bin, fi * 8, flags, rms_u16, centroid_u16, flux_u16)

        prev_rms = rms
        prev_bins = cur_bins

    stats = {
        "hop_samples": hop,
        "window_samples": win,
        "peak_frame_index": peak_frame_idx,
        "peak_frame_ms": round((peak_frame_idx * hop / sr) * 1000.0, 1),
        "peak_rms": round(peak_frame_rms, 4),
    }
    return bytes(spec_u8), bytes(state_bin), stats


def compute_l2_normalized_512d_embedding(samples: list[float], sr: int = SAMPLE_RATE) -> list[float]:
    """Derive a deterministic, audio-grounded, unit-L2 512d float32 embedding vector."""
    n = len(samples)
    # Extract 32 real audio-grounded summary descriptors (16 temporal RMS + 16 frequency bands)
    seg_len = max(1, n // 16)
    temporal = []
    for k in range(16):
        seg = samples[k * seg_len : min(n, (k + 1) * seg_len)]
        rms = math.sqrt(sum(x * x for x in seg) / max(1, len(seg)))
        temporal.append(rms)

    win = 512
    mid = max(0, (n // 2) - (win // 2))
    frame = samples[mid : mid + win]
    spectral = []
    for b in range(16):
        f = 180.0 * ((4800.0 / 180.0) ** (b / 15.0))
        c = 2.0 * math.cos(2.0 * math.pi * f / sr)
        s1 = 0.0
        s2 = 0.0
        for x in frame:
            s0 = x + c * s1 - s2
            s2 = s1
            s1 = s0
        mag = math.sqrt(max(1e-12, s1 * s1 + s2 * s2 - c * s1 * s2)) / (win * 0.5)
        spectral.append(math.log10(1.0 + 20.0 * mag))

    basis = temporal + spectral  # 32 real descriptors
    rng = random.Random(2026122803)
    raw = []
    for d in range(512):
        # Deterministic structured random projection of the 32 real audio descriptors
        val = 0.0
        for j in range(32):
            val += basis[j] * rng.gauss(0.0, 1.0)
        raw.append(val)

    norm = math.hypot(*raw)
    return [v / norm for v in raw]


def _set_embedded_media_meta(
    bundle_dir: Path,
    manifest: dict[str, Any],
    *,
    media_id: str,
    duration_ms: float,
    sample_rate_hz: int = SAMPLE_RATE,
    channels: int = 1,
    role: str = "primary",
) -> dict[str, Any]:
    for item in manifest["media"]:
        if item["id"] == media_id:
            item["duration_ms"] = duration_ms
            item["sample_rate_hz"] = sample_rate_hz
            item["channels"] = channels
            item["role"] = role
    return _sync_bundle_metadata(bundle_dir, manifest, include_markdown=True)


def _sign_genesis_layer(
    bundle_dir: Path,
    manifest: dict[str, Any],
    genesis_id: str,
    *,
    signed_at: str,
    purpose: str = "authorship",
    timestamps: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    gen_hex = genesis_id.removeprefix("sha256:")
    gen_bytes = (bundle_dir / "layers" / "sha256" / f"{gen_hex}.json").read_bytes()
    sig_rel, _, sig_bytes = a.sign_layer_bytes(
        gen_bytes,
        TEST_ED25519_SEED,
        signed_at=signed_at,
        signer_label=TEST_SIGNER_LABEL,
        purpose=purpose,
        timestamps=timestamps,
    )
    sig_file = bundle_dir / sig_rel
    sig_file.parent.mkdir(parents=True, exist_ok=True)
    sig_file.write_bytes(sig_bytes)
    return _sync_bundle_metadata(bundle_dir, manifest, include_markdown=True)


def _make_fake_rfc3161_token(label: str) -> str:
    """Deterministic synthetic base64 RFC 3161 placeholder token for offline demo inspection."""
    import base64

    payload = b"AUDITUM-DEMO-SYNTHETIC-RFC3161:" + hashlib.sha256(label.encode("utf-8")).digest()
    return base64.b64encode(payload).decode("ascii")


# =============================================================================
# Demo Builders
# =============================================================================


def build_demo_01_bioacoustics(tmp: Path) -> dict[str, Any]:
    """Demo 01: Bioacoustics Dawn Chorus — Model vs Human Dispute + Redacted GPS."""
    samples, wav_bytes = synth_dawn_chorus_10s()
    wav_sha = hashlib.sha256(wav_bytes).hexdigest()

    # Deterministic 16 kHz downmix digest for input_rendition proof
    downmix_16k_digest = hashlib.sha256(
        b"pcm_s16le_16000hz_mono_bandpass_150_8000:" + wav_bytes[:4096] + wav_sha.encode("ascii")
    ).hexdigest()

    src_dir = tmp / "demo-01-full.auditum.d"
    _, mf, gid = a.init_bundle(
        src_dir,
        subject="Montane cloud-forest dawn chorus (10s, GPS redacted for public sharing)",
        created_at="2026-12-28T05:42:00Z",
        occurred_at="2026-12-28T05:38:12Z",
        time_zone="America/Bogota",
        projection="full",
        profiles=["auditum.governance/1"],
        logical_ids=["urn:example:bioacoustics:montane-ridge-2026-12-28-0538"],
        media_files=[("m0", wav_bytes, "wav", "audio/wav")],
        media_bindings=[
            {
                "media_id": "m0",
                "sha256": wav_sha,
                "byte_length": len(wav_bytes),
                "mime_type": "audio/wav",
            }
        ],
        capture_apparatus={
            "device": "Autonomous Field Unit (synthetic AudioMoth-class demo)",
            "microphones": ["MEMS omnidirectional capsule"],
            "software": "auditum-demo-synth/0.3.0",
            "sample_rate_hz": SAMPLE_RATE,
            "channels": 1,
            "bit_depth": 16,
            "sample_format": "pcm_int",
            "clock_source": "gps_pps",
            "notes": "Synthesized dawn-chorus showcase clip for offline player verification.",
        },
        environment={
            "coarse_region": "Northern Andean Cloud Forest (10 km conservation grid)",
            "setting": "Montane ridge canopy at civil twilight",
            "notes": "Precise nesting coordinates isolated in private_conservation disclosure and stripped on export.",
        },
        disclosures=[
            {
                "schema": "auditum.disclosure/1",
                "audience": "private_conservation",
                "category": "location",
                "created_at": "2026-12-28T05:42:00Z",
                "payload": {
                    "latitude_deg": 6.244201,
                    "longitude_deg": -75.581214,
                    "elevation_m": 2410,
                    "nesting_site_id": "SYNTH-NEST-04",
                },
                "retention_note": "Strip prior to public release under endangered-species habitat stewardship.",
                "redaction_hint": {
                    "absence_kind": "unavailable",
                    "subject": "exact_nesting_coordinates",
                    "attributed_to": "conservation-stewardship-board",
                },
            }
        ],
        spec_revision=SPEC_REV,
        include_markdown=True,
        overwrite=True,
    )
    _set_embedded_media_meta(src_dir, mf, media_id="m0", duration_ms=10000.0)

    # Layer 2: Decoupled media_release permitting public playback of m0 while GPS stays stripped
    rel_id, _ = a.append_layer(
        src_dir,
        {
            "kind": "governance",
            "subtype": "media_release",
            "authority": "conservation-stewardship-board",
            "media_releases": [
                {
                    "media_sha256": wav_sha,
                    "genesis_id": gid,
                    "audience": "public",
                    "authorized_by": "conservation-stewardship-board",
                    "basis": "Public acoustic ecology release with exact nesting coordinates redacted",
                }
            ],
        },
        parent_ids=[gid],
        created_at="2026-12-28T05:45:00Z",
    )

    # Layer 3: BirdNET-style model pass (heard_allowed: false, 16 kHz input_rendition)
    model_id, _ = a.append_layer(
        src_dir,
        {
            "kind": "observation",
            "listener": {
                "type": "model",
                "id": "model:aviannet-2.4-demo",
                "label": "AvianNet-2.4 (synthetic demo pass)",
                "role": "species_classifier",
            },
            "time_basis": "media_offset_ms",
            "media_ref": "m0",
            "listening_mode": "bioacoustic-classification",
            "mode_frame": {
                "family": "signal_material_machine",
                "mode_id": "bioacoustic-classification",
                "submodes": ["species-detection", "spectral-peak"],
                "role": "primary",
                "causal_situation": "acousmatic_contextual",
                "tradition": "computational-bioacoustics",
            },
            "sonic_register": "electroacoustic_mediated",
            "auditory_scales": ["event", "soundscape"],
            "clock_domain": "media_sample",
            "evidence_level": "model_inferred",
            "target_kind": "media",
            "context_policy": "independent",
            "apparatus": {
                "name": "AvianNet Classifier",
                "version": "2.4.0",
                "model_id": "open-bioacoustics/aviannet-2.4",
                "runtime_backend": "onnxruntime-cpu",
                "substrate": "neural_audio_model",
                "aperture_hz": [150, 8000],
                "known_blind_spots": [
                    "overlapping multi-species choruses above 3 kHz",
                    "sub-150 Hz wind and canopy floor filtered prior to inference",
                ],
            },
            "input_rendition": {
                "submitted_sha256": downmix_16k_digest,
                "representation_form": "mel_spectrogram",
                "sample_rate_hz": 16000,
                "channels": 1,
                "start_ms": 0,
                "end_ms": 10000,
                "encoding": "pcm_s16le_16khz_to_64mel",
                "transformations": [
                    "resample_22050_to_16000hz",
                    "highpass_150hz",
                    "log_mel_64bins_3s_window",
                ],
                "binding_basis": "verified",
            },
            "claim_permissions": {
                "heard_allowed": False,
                "measured_allowed": True,
                "inferred_allowed": True,
                "must_include_undetermined": True,
            },
            "telemetry": {"status": "complete", "latency_ms": 138.4},
            "summary": "Independent 16 kHz classifier pass identifying three candidate avian vocalization windows.",
            "tiers": [
                {
                    "name": "candidate_species",
                    "category": "ecology_context",
                    "submode": "species-detection",
                    "auditory_scale": "event",
                    "events": [
                        {
                            "label": "Candidate: Turdus fuscater (ascending warble)",
                            "start_ms": 900,
                            "end_ms": 2300,
                            "basis": "inferred",
                            "confidence": 0.91,
                            "confidence_kind": "uncalibrated_score",
                            "value": "Turdus fuscater",
                            "value_status": "known",
                        },
                        {
                            "label": "Candidate: Grallaria ruficapilla (two-note call + echo)",
                            "start_ms": 3600,
                            "end_ms": 5400,
                            "basis": "inferred",
                            "confidence": 0.86,
                            "confidence_kind": "uncalibrated_score",
                            "value": "Grallaria ruficapilla",
                            "value_status": "known",
                        },
                        {
                            "label": "Candidate: Grallaria ruficapilla (merged canopy chorus)",
                            "start_ms": 6400,
                            "end_ms": 8600,
                            "basis": "inferred",
                            "confidence": 0.74,
                            "confidence_kind": "uncalibrated_score",
                            "uncertainty": "Classifier window merges overlapping frequency bands",
                            "value": "Grallaria ruficapilla",
                            "value_status": "known",
                        },
                    ],
                },
                {
                    "name": "inference_limits",
                    "category": "undetermined_limits",
                    "events": [
                        {
                            "label": "sub_150hz_canopy_ambient",
                            "start_ms": 0,
                            "end_ms": 10000,
                            "basis": "undetermined",
                            "value_status": "unknown",
                            "absence_reason": "16 kHz high-pass preprocessing removes spectral energy below 150 Hz.",
                        }
                    ],
                },
            ],
            "limits": [
                "Model operates on a 16 kHz mel-spectrogram downmix with heard_allowed=false; outputs are inferences, not embodied listening."
            ],
        },
        parent_ids=[rel_id],
        created_at="2026-12-28T05:50:00Z",
    )

    # Layer 4: Human ornithologist pass (informed by model pass, listening directly)
    human_id, _ = a.append_layer(
        src_dir,
        {
            "kind": "observation",
            "listener": {
                "type": "human",
                "id": "human:ornithologist-01",
                "label": "Field Ornithologist",
                "role": "field_recordist",
            },
            "time_basis": "media_offset_ms",
            "media_ref": "m0",
            "listening_mode": "field-bioacoustics",
            "mode_frame": {
                "family": "ecological_mediated_lineage",
                "mode_id": "field-bioacoustics",
                "submodes": ["microhabitat-listening", "species-contextualization"],
                "role": "corrective",
                "causal_situation": "acousmatic_contextual",
                "tradition": "field-ornithology",
            },
            "sonic_register": "electroacoustic_mediated",
            "auditory_scales": ["event", "phrase", "soundscape"],
            "clock_domain": "ecological_cycle",
            "evidence_level": "direct_perceptual",
            "target_kind": "media",
            "context_policy": "informed",
            "context_layer_ids": [model_id],
            "apparatus": {
                "name": "Open-back reference headphones (direct 22.05 kHz WAV)",
                "substrate": "human_embodied",
                "known_blind_spots": ["frequencies above 11.025 kHz Nyquist limit of capture"],
            },
            "summary": "Human field review confirms first two phrases and flags an overlapping two-individual duet at 6.4s-8.6s.",
            "tiers": [
                {
                    "name": "ornithologist_listening",
                    "category": "ecology_context",
                    "auditory_scale": "phrase",
                    "events": [
                        {
                            "label": "Ascending thrush-like phrase (clear solo onset)",
                            "start_ms": 900,
                            "end_ms": 2300,
                            "basis": "observed",
                        },
                        {
                            "label": "Two-note antpitta-like phrase with distant ridge echo",
                            "start_ms": 3600,
                            "end_ms": 5400,
                            "basis": "observed",
                        },
                        {
                            "label": "Overlapping duet: lower sustained whistle (~1.6 kHz) + upper FM chirps (3.2-4.3 kHz)",
                            "start_ms": 6400,
                            "end_ms": 8600,
                            "basis": "interpreted",
                            "notes": "Distinct contour separation indicates two concurrent individuals rather than one species.",
                        },
                    ],
                },
                {
                    "name": "ambient_ridge_bed",
                    "category": "spatial_field",
                    "auditory_scale": "soundscape",
                    "events": [
                        {
                            "label": "Soft canopy breeze and morning ridge resonance",
                            "start_ms": 0,
                            "end_ms": 10000,
                            "basis": "observed",
                        }
                    ],
                },
            ],
        },
        parent_ids=[model_id],
        created_at="2026-12-28T06:15:00Z",
    )

    # Layer 5: Open dispute preserving disagreement without overwriting the model layer
    dispute_id, _ = a.append_layer(
        src_dir,
        {
            "kind": "dispute",
            "target_layer_ids": [model_id],
            "status": "open",
            "actor": {
                "type": "human",
                "id": "human:ornithologist-01",
                "label": "Field Ornithologist",
                "role": "field_recordist",
            },
            "subject": "Single-species attribution at 6.4s-8.6s overlaps two distinct vocalizers",
            "time_range_ms": [6400, 8600],
            "note": (
                "AvianNet-2.4 collapses the 6400-8600 ms window into a single candidate taxon "
                "(confidence 0.74). Direct listening separates a sustained ~1.6 kHz whistle from "
                "rapid 3.2-4.3 kHz FM chirps. Both accounts remain preserved side-by-side pending "
                "voucher review."
            ),
        },
        parent_ids=[human_id],
        created_at="2026-12-28T06:18:00Z",
    )

    # Project to public redacted snapshot: strip GPS disclosure, keep playable 10s audio!
    out_path = DEMOS_DIR / "demo-01-bioacoustics-redacted.auditum"
    _, proj_mf, receipt_id = a.project(
        src_dir,
        out_path,
        target_projection="redacted",
        authority="conservation-stewardship-board",
        context={
            "destination_audience": "public",
            "evaluation_time": "2026-12-28T06:30:00Z",
            "public_fields_reviewed": True,
            "approved_receipts": [rel_id],
            "trusted_authorities": ["conservation-stewardship-board"],
        },
        strip_audiences=["private_conservation"],
        strip_media=False,
        created_at="2026-12-28T06:25:00Z",
        note="Stripped private_conservation GPS nesting coordinates; 10s dawn-chorus audio released for public listening.",
        include_markdown=True,
        overwrite=True,
    )

    rep = a.verify(out_path, verify_signatures=True)
    assert rep.ok, f"demo-01 verification failed: {rep.errors}"
    assert rep.media_count == 1 and rep.disclosure_count == 0
    assert a.authorize_export(
        out_path,
        {
            "destination_audience": "public",
            "evaluation_time": "2026-12-28T18:00:00Z",
            "public_fields_reviewed": True,
            "approved_receipts": [rel_id],
            "trusted_authorities": ["conservation-stewardship-board"],
        },
    )
    return {
        "id": "demo-01-bioacoustics-redacted",
        "title": "01 · Bioacoustics Dawn Chorus (Model vs. Human Dispute & Redacted GPS)",
        "file": out_path.name,
        "kind": "archive",
        "bytes": out_path.stat().st_size,
        "sha256": hashlib.sha256(out_path.read_bytes()).hexdigest(),
        "genesis_id": proj_mf["genesis_id"],
        "head_ids": proj_mf["head_ids"],
        "projection": proj_mf["projection"],
        "duration_ms": 10000,
        "layers": rep.layer_count,
        "signatures_verified": rep.signatures_verified,
        "features": 0,
        "profiles": proj_mf["profiles"],
        "recommended_mode": "audio",
        "key_layers": {
            "release": rel_id,
            "model_observation": model_id,
            "human_observation": human_id,
            "dispute": dispute_id,
            "projection_receipt": receipt_id,
        },
        "summary": (
            "10s synthesized Andean dawn chorus with an independent 16 kHz model pass "
            "(heard_allowed: false), a human ornithologist observation, an open dispute "
            "at 6.4-8.6s, and a projection receipt proving GPS nesting coordinates were stripped."
        ),
    }


def build_demo_02_acoulogy(tmp: Path) -> dict[str, Any]:
    """Demo 02: Multi-Mode Acoulogy — [120,48] uint8 Spectral Tensor + Binary State + Ear Swarm."""
    samples, wav_bytes = synth_metallic_acoulogy_10s()
    wav_sha = hashlib.sha256(wav_bytes).hexdigest()
    spec_bytes, state_bytes, dsp_stats = compute_quantized_spectral_tensor_and_state(samples)
    spec_sha = hashlib.sha256(spec_bytes).hexdigest()
    state_sha = hashlib.sha256(state_bytes).hexdigest()

    bdir = tmp / "demo-02.auditum.d"
    _, mf, gid = a.init_bundle(
        bdir,
        subject="Resonant metallic strike & sustained harmonic wash (3-pass acoulogical swarm)",
        created_at="2026-12-28T09:00:00Z",
        occurred_at="2026-12-28T08:55:00Z",
        time_zone="UTC",
        projection="full",
        profiles=["auditum.governance/1", "auditum.acoulogy/1"],
        logical_ids=["urn:example:acoulogy:metallic-resonance-study-02"],
        media_files=[("m0", wav_bytes, "wav", "audio/wav")],
        media_bindings=[
            {
                "media_id": "m0",
                "sha256": wav_sha,
                "byte_length": len(wav_bytes),
                "mime_type": "audio/wav",
            }
        ],
        capture_apparatus={
            "device": "Studio Acousmatic Capture Rig (synthetic demo)",
            "microphones": ["Small-diaphragm condenser (mono close-mid)"],
            "software": "auditum-demo-synth/0.3.0",
            "sample_rate_hz": SAMPLE_RATE,
            "channels": 1,
            "bit_depth": 16,
            "sample_format": "pcm_int",
            "clock_source": "wordclock",
        },
        spec_revision=SPEC_REV,
        include_markdown=True,
        overwrite=True,
    )
    _set_embedded_media_meta(bdir, mf, media_id="m0", duration_ms=10000.0)

    # Decoupled media_release permitting public playback of synthetic audio m0
    rel_id, _ = a.append_layer(
        bdir,
        {
            "kind": "governance",
            "subtype": "media_release",
            "authority": "showcase-demo-steward",
            "media_releases": [
                {
                    "media_sha256": wav_sha,
                    "genesis_id": gid,
                    "audience": "public",
                    "authorized_by": "showcase-demo-steward",
                    "basis": "Open synthetic acoulogy showcase release for public browser playback",
                }
            ],
        },
        parent_ids=[gid],
        created_at="2026-12-28T09:01:00Z",
    )

    # Pass 1: signal_material_machine DSP pass with [120, 48] uint8 spectral_tensor + 8B/frame binary_code
    dsp_id, _ = a.append_layer(
        bdir,
        {
            "kind": "observation",
            "listener": {
                "type": "model",
                "id": "dsp:spectral-state-analyzer-v1",
                "label": "Deterministic Spectral & Frame-State Analyzer",
                "role": "signal_inspector",
            },
            "time_basis": "media_offset_ms",
            "media_ref": "m0",
            "listening_mode": "signal-inspection",
            "mode_frame": {
                "family": "signal_material_machine",
                "mode_id": "signal-inspection",
                "submodes": ["spectral-envelope", "onset-flux", "binary-state-stream"],
                "role": "primary",
                "causal_situation": "acousmatic_unidentified",
                "tradition": "spectral-dsp",
            },
            "sonic_register": "machine_signal",
            "auditory_scales": ["micro", "event"],
            "clock_domain": "audio_buffer",
            "evidence_level": "instrument_measured",
            "target_kind": "media",
            "context_policy": "independent",
            "apparatus": {
                "name": "Goertzel 48-Band Analyzer",
                "version": "1.0.0",
                "substrate": "dsp_deterministic",
                "aperture_hz": [120, 8800],
                "known_blind_spots": [
                    "phase discarded (magnitude-only quantized energy)",
                    "energy below 120 Hz or above 8.8 kHz outside 48-bin grid",
                ],
            },
            "claim_permissions": {
                "heard_allowed": False,
                "measured_allowed": True,
                "must_include_undetermined": True,
            },
            "feature_refs": [
                {
                    "sha256": spec_sha,
                    "mime": "application/octet-stream",
                    "kind": "coarse_log_spectrogram",
                    "path": f"features/sha256/{spec_sha}.u8",
                    "dtype": "uint8",
                    "representation_class": "spectral_tensor",
                    "reconstructability": "low_res_spectral",
                    "source_media_ref": "m0",
                    "source_media_sha256": wav_sha,
                    "source_kind": "media",
                    "window_ms": [0, 10000],
                    "reidentification_risk": "low",
                    "tensor": {
                        "shape": [120, 48],
                        "axes": ["time", "freq_bin"],
                        "layout": "c_contiguous_le",
                        "quantization": {
                            "scale": 0.313725,
                            "zero_point": 0,
                            "min_value": -80.0,
                            "max_value": 0.0,
                            "unit": "dBFS",
                        },
                    },
                    "spectral": {
                        "transform": "mel",
                        "sample_rate_hz": SAMPLE_RATE,
                        "window_samples": dsp_stats["window_samples"],
                        "hop_samples": dsp_stats["hop_samples"],
                        "n_bins": 48,
                        "freq_scale": "log",
                        "fmin_hz": 120.0,
                        "fmax_hz": 8800.0,
                        "phase_preserved": False,
                        "losses": [
                            "phase discarded",
                            "83.3 ms frame hop blurs micro-transients",
                            "8-bit dBFS quantization across [-80, 0] dB",
                        ],
                    },
                },
                {
                    "sha256": state_sha,
                    "mime": "application/octet-stream",
                    "kind": "listening_state_stream",
                    "path": f"features/sha256/{state_sha}.bin",
                    "dtype": "binary",
                    "representation_class": "binary_code",
                    "reconstructability": "non_invertible_summary",
                    "source_media_ref": "m0",
                    "source_media_sha256": wav_sha,
                    "source_kind": "media",
                    "window_ms": [0, 10000],
                    "reidentification_risk": "low",
                    "binary_code": {
                        "grammar_id": "auditum.demo.frame-state/1",
                        "encoding": "raw_binary",
                        "record_stride_bytes": 8,
                        "executable": False,
                        "bitfield_layout": [
                            {
                                "name": "onset_flag",
                                "bit_offset": 0,
                                "bit_width": 1,
                                "interpretation": "1 when frame RMS jumps >1.8x",
                            },
                            {
                                "name": "sustain_flag",
                                "bit_offset": 1,
                                "bit_width": 1,
                                "interpretation": "1 during active harmonic wash",
                            },
                            {
                                "name": "rms_u16",
                                "bit_offset": 16,
                                "bit_width": 16,
                                "interpretation": "Unsigned 16-bit scaled frame RMS",
                            },
                            {
                                "name": "centroid_bin_u16",
                                "bit_offset": 32,
                                "bit_width": 16,
                                "interpretation": "Energy-weighted dominant bin index (0..47)",
                            },
                            {
                                "name": "flux_u16",
                                "bit_offset": 48,
                                "bit_width": 16,
                                "interpretation": "Unsigned 16-bit positive spectral flux",
                            },
                        ],
                    },
                },
            ],
            "summary": (
                "Deterministic DSP extraction of a [120, 48] uint8 quantized spectrogram "
                "and 8-byte/frame binary listening state stream."
            ),
            "tiers": [
                {
                    "name": "spectral_onsets",
                    "category": "signal_measurement",
                    "submode": "onset-flux",
                    "auditory_scale": "micro",
                    "feature_ref_sha256": spec_sha,
                    "events": [
                        {
                            "label": "Primary impulsive metallic attack",
                            "start_ms": 380,
                            "end_ms": 760,
                            "basis": "measured",
                            "value": dsp_stats["peak_rms"],
                            "unit": "rms_linear",
                        },
                        {
                            "label": "Secondary upper-partial re-excitation",
                            "start_ms": 6180,
                            "end_ms": 6650,
                            "basis": "measured",
                        },
                    ],
                },
                {
                    "name": "frame_state_summary",
                    "category": "mediation_apparatus",
                    "auditory_scale": "event",
                    "feature_ref_sha256": state_sha,
                    "events": [
                        {
                            "label": "Sustained resonant harmonic band (sustain_flag active)",
                            "start_ms": 2600,
                            "end_ms": 8800,
                            "basis": "measured",
                        }
                    ],
                },
                {
                    "name": "dsp_limits",
                    "category": "undetermined_limits",
                    "events": [
                        {
                            "label": "physical_instrument_material",
                            "start_ms": 0,
                            "end_ms": 10000,
                            "basis": "undetermined",
                            "value_status": "unknown",
                            "absence_reason": "Magnitude spectrogram alone cannot prove physical alloy or beater material.",
                        }
                    ],
                },
            ],
        },
        parent_ids=[rel_id],
        created_at="2026-12-28T09:02:00Z",
        features=[
            (spec_bytes, "u8", "application/octet-stream"),
            (state_bytes, "bin", "application/octet-stream"),
        ],
    )

    # Pass 2: perceptual_morphological reduced-listening pass with auditum.acoulogy/1 morphology
    morph_id, _ = a.append_layer(
        bdir,
        {
            "kind": "observation",
            "listener": {
                "type": "human",
                "id": "human:acoulogist-01",
                "label": "Reduced-Listening Analyst",
                "role": "acoulogical_listener",
            },
            "time_basis": "media_offset_ms",
            "media_ref": "m0",
            "listening_mode": "reduced-listening",
            "mode_frame": {
                "family": "perceptual_morphological",
                "mode_id": "reduced-listening",
                "submodes": ["spectromorphology", "typomorphology"],
                "role": "comparative",
                "causal_situation": "acousmatic_unidentified",
                "tradition": "schaeffer-smalley-spectromorphology",
            },
            "sonic_register": "acousmatic",
            "auditory_scales": ["event", "phrase"],
            "clock_domain": "session_relative",
            "evidence_level": "direct_perceptual",
            "target_kind": "media",
            "context_policy": "informed",
            "context_layer_ids": [dsp_id],
            "apparatus": {
                "name": "Nearfield studio monitors (acousmatic playback)",
                "substrate": "human_cochlear",
                "known_blind_spots": ["monophonic collapse removes binaural spatial cues"],
            },
            "summary": "Reduced-listening spectromorphological analysis separating nodal strike attack, shimmering allure, and sustained harmonic continuant.",
            "tiers": [
                {
                    "name": "spectromorphology",
                    "category": "spectral_morphology",
                    "submode": "spectromorphology",
                    "auditory_scale": "phrase",
                    "events": [
                        {
                            "label": "Sharp nodal strike opening into inharmonic halo",
                            "start_ms": 400,
                            "end_ms": 2800,
                            "basis": "observed",
                        },
                        {
                            "label": "Emergent bowed harmonic wash with gentle beating allure",
                            "start_ms": 2600,
                            "end_ms": 8800,
                            "basis": "interpreted",
                        },
                        {
                            "label": "Upper-register crystalline re-articulation and long taper",
                            "start_ms": 6200,
                            "end_ms": 9800,
                            "basis": "observed",
                        },
                    ],
                }
            ],
            "ext": {
                "auditum.acoulogy/1": {
                    "schema": "auditum.acoulogy/1",
                    "clocks": [
                        {
                            "clock_id": "pcm_clock",
                            "domain": "media_sample",
                            "rate_hz": SAMPLE_RATE,
                            "source": "22.05 kHz WAV sample grid",
                        },
                        {
                            "clock_id": "frame_clock",
                            "domain": "audio_buffer",
                            "resolution_ms": round(dsp_stats["hop_samples"] * 1000.0 / SAMPLE_RATE, 2),
                            "source": "120-frame spectral hop",
                        },
                    ],
                    "apertures": [
                        {
                            "aperture_id": "ap-spectral",
                            "kind": "frequency_band",
                            "range_hz": [120, 8800],
                            "description": "48-bin log-spaced DSP magnitude aperture",
                            "blind_spots": ["phase relations", "sub-120 Hz fundamentals"],
                        }
                    ],
                    "mediations": {
                        "transduction": "Synthesized digital source presented through studio monitors",
                        "encoding_compression": "16-bit 22.05 kHz uncompressed mono PCM",
                        "segmentation_windowing": "256-sample Hann window at 83.3 ms hop",
                        "representation_projection": "48-band uint8 dBFS spectral tensor + 8B/frame bitfield",
                        "interface_playback": "Zero-copy browser Blob.slice() deck",
                        "institutional_governance": "Open Creative Commons or Apache-2.0 showcase specimen",
                    },
                    "risks": {
                        "causal_overreach": {
                            "level": "medium",
                            "note": "Inharmonic partials evoke bronze percussion despite synthetic origin.",
                        },
                        "vococentrism": {"level": "none"},
                        "anthropocentrism": {"level": "low"},
                        "false_consensus": {"level": "low"},
                        "reidentification_privacy": {"level": "none"},
                        "machinic_hallucination": {"level": "low"},
                    },
                    "morphology": {
                        "mass": "nodal",
                        "dynamic_profile": "impulsive-to-sustained swell",
                        "harmonic_timbre": "inharmonic metallic bell partials fused with fifth-rich harmonic wash",
                        "grain": "fine crystalline shimmer",
                        "allure": "slow 0.78 Hz breathing pulsation",
                        "motion_growth": "unidirectional emergence with mid-phrase re-excitation",
                        "spectral_space": "mid-low anchor (185 Hz) expanding into bright upper canopy (3.4 kHz)",
                        "onset_continuant_termination": {
                            "onset": "Crisp transient strike at 400 ms",
                            "continuant": "Beating inharmonic decay merging into sustained harmonic cloud (2.6-8.8 s)",
                            "termination": "Gradual resonant taper into silence by 10.0 s",
                        },
                    },
                    "figurative": {"present": False},
                    "ergo_auditory": {"feedback_loop": False},
                    "cross_scale_relations": [
                        {
                            "from_scale": "micro",
                            "to_scale": "phrase",
                            "relation": "aggregates_into",
                            "from_tier": "spectral_onsets",
                            "to_tier": "spectromorphology",
                            "time_range_ms": [400, 8800],
                            "note": "Micro-scale partial beating coalesces into phrase-scale harmonic allure.",
                        }
                    ],
                    "human_projections": [
                        {
                            "kind": "spectrogram_tile",
                            "source_feature_sha256": spec_sha,
                            "transform_description": "48-bin uint8 log-frequency magnitude matrix rendered as a visual heatmap",
                            "losses": ["phase discarded", "temporal smearing at 83.3 ms hop"],
                            "not_direct_human_hearing": True,
                        }
                    ],
                }
            },
        },
        parent_ids=[dsp_id],
        created_at="2026-12-28T09:10:00Z",
    )

    # Pass 3: ear_swarm synthesis pass with verified causal influence_edges
    swarm_id, _ = a.append_layer(
        bdir,
        {
            "kind": "observation",
            "listener": {
                "type": "ensemble",
                "id": "ensemble:acoulogy-swarm-demo-02",
                "label": "Multi-Mode Listening Swarm (DSP + Reduced Listening)",
                "role": "ensemble_synthesizer",
            },
            "time_basis": "media_offset_ms",
            "media_ref": "m0",
            "listening_mode": "multi-mode-synthesis",
            "mode_frame": {
                "family": "critical_evidentiary_sovereign",
                "mode_id": "ear-swarm-synthesis",
                "submodes": ["cross-mode-reconciliation", "plural-preservation"],
                "role": "comparative",
                "causal_situation": "acousmatic_unidentified",
                "tradition": "plural-acoulogy",
            },
            "sonic_register": "hybrid",
            "auditory_scales": ["multi_scale"],
            "clock_domain": "session_relative",
            "evidence_level": "second_order_report",
            "target_kind": "layer",
            "report_of_layer_ids": [dsp_id, morph_id],
            "context_policy": "informed",
            "context_layer_ids": [dsp_id, morph_id],
            "apparatus": {
                "name": "Plural Swarm Synthesis Protocol",
                "substrate": "hybrid_ensemble",
            },
            "summary": "Ear-swarm synthesis linking deterministic DSP onset/spectral metrics with reduced-listening spectromorphology while preserving both claim ceilings.",
            "tiers": [
                {
                    "name": "swarm_alignment",
                    "category": "aesthetic_evaluation",
                    "auditory_scale": "multi_scale",
                    "events": [
                        {
                            "label": "Attack-to-allure bridge corroborated across DSP flux and perceptual morphology",
                            "start_ms": 400,
                            "end_ms": 8800,
                            "basis": "interpreted",
                            "notes": "DSP marks exact onset spikes (400 ms, 6200 ms); reduced listening accounts for the continuous allure bridging both events.",
                        }
                    ],
                },
                {
                    "name": "preserved_disagreements",
                    "category": "undetermined_limits",
                    "events": [
                        {
                            "label": "source_material_bracketed",
                            "start_ms": 0,
                            "end_ms": 10000,
                            "basis": "undetermined",
                            "value_status": "unknown",
                            "absence_reason": "Both passes bracket physical causation; metallic impression is perceptual, not verified acoustic bronze.",
                        }
                    ],
                },
            ],
            "ext": {
                "auditum.acoulogy/1": {
                    "schema": "auditum.acoulogy/1",
                    "ensemble": {
                        "kind": "ear_swarm",
                        "participant_layer_ids": [dsp_id, morph_id],
                        "influence_edges": [
                            {
                                "from_layer_id": dsp_id,
                                "to_layer_id": morph_id,
                                "relation": "calibrated_by",
                                "note": "Deterministic spectral onset timings calibrated reduced-listening temporal anchors without overriding perceptual morphology.",
                            }
                        ],
                        "permissions_preserved": True,
                        "disagreements_preserved": True,
                        "dissolution_rule": "Dissolve temporary listening swarm after single-encounter synthesis.",
                    },
                    "alternative_readings": [
                        {
                            "reading_id": "alt-synthetic-bell",
                            "summary": "Additive inharmonic synthesis rather than physical struck metal.",
                            "basis": "inferred",
                            "mode_id": "signal-inspection",
                            "confidence": 0.88,
                            "layer_id": dsp_id,
                        }
                    ],
                }
            },
        },
        parent_ids=[morph_id],
        created_at="2026-12-28T09:16:00Z",
    )

    out_path = DEMOS_DIR / "demo-02-multi-mode-acoulogy.auditum"
    a.pack(bdir, out_path, overwrite=True)
    rep = a.verify(out_path, verify_signatures=True)
    assert rep.ok, f"demo-02 verification failed: {rep.errors}"
    assert a.authorize_export(
        out_path,
        {
            "destination_audience": "public",
            "evaluation_time": "2026-12-28T18:00:00Z",
            "public_fields_reviewed": True,
            "approved_receipts": [rel_id],
            "trusted_authorities": ["showcase-demo-steward"],
            "approved_feature": [spec_sha, state_sha],
            "allow_low_res_spectral": True,
        },
    )
    final_mf = load_container(out_path).manifest
    return {
        "id": "demo-02-multi-mode-acoulogy",
        "title": "02 · Multi-Mode Acoulogy (Spectral Tensor, Binary State & Ear Swarm)",
        "file": out_path.name,
        "kind": "archive",
        "bytes": out_path.stat().st_size,
        "sha256": hashlib.sha256(out_path.read_bytes()).hexdigest(),
        "genesis_id": final_mf["genesis_id"],
        "head_ids": final_mf["head_ids"],
        "projection": final_mf["projection"],
        "duration_ms": 10000,
        "layers": rep.layer_count,
        "signatures_verified": rep.signatures_verified,
        "features": 2,
        "profiles": final_mf["profiles"],
        "recommended_mode": "audio",
        "key_layers": {
            "dsp_pass": dsp_id,
            "morphological_pass": morph_id,
            "ear_swarm_pass": swarm_id,
        },
        "summary": (
            "10s resonant metallic strike and harmonic wash with a 3-pass DAG: "
            "[120, 48] uint8 quantized spectrogram + 8B/frame binary listening-state stream, "
            "reduced-listening auditum.acoulogy/1 morphology, and causal ear_swarm synthesis."
        ),
    }


def build_demo_03_clap_kinship(tmp: Path) -> dict[str, Any]:
    """Demo 03: Warm Tonal Bell Sequence — L2-Normalized 512d Float32 Embedding & Kinship."""
    samples, wav_bytes = synth_tonal_bells_8s()
    wav_sha = hashlib.sha256(wav_bytes).hexdigest()
    vec_512 = compute_l2_normalized_512d_embedding(samples)
    l2_norm = math.hypot(*vec_512)
    assert abs(l2_norm - 1.0) < 1e-5

    preproc_sha = hashlib.sha256(
        b"resample_48khz_mono_peak_norm_mel_64_window_1024_hop_480_l2_mean"
    ).hexdigest()
    emb_space = {
        "model": "laion/clap-htsat-unfused",
        "revision": "demo-deterministic-2026-12",
        "preprocessing_sha256": preproc_sha,
        "dimensions": 512,
        "pooling": "mean_l2",
        "metric": "cosine",
    }
    emb_ref, emb_path, emb_bytes = a.build_embedding_feature(
        vec_512,
        emb_space,
        window_ms=(0, 8000),
        reidentification_risk="low",
        kind="clap_audio_embedding",
    )
    # Enrich with v1.0-draft3 explicit representation_class, reconstructability, tensor & media binding
    emb_ref["representation_class"] = "embedding"
    emb_ref["reconstructability"] = "non_invertible_summary"
    emb_ref["source_media_ref"] = "m0"
    emb_ref["source_media_sha256"] = wav_sha
    emb_ref["source_kind"] = "media"
    emb_ref["tensor"] = {"shape": [512], "axes": ["dim"], "layout": "c_contiguous_le"}

    bdir = tmp / "demo-03.auditum.d"
    _, mf, gid = a.init_bundle(
        bdir,
        subject="Warm pentatonic bell sequence (8s, 512d L2-normalized embedding kinship anchor)",
        created_at="2026-12-28T11:00:00Z",
        occurred_at="2026-12-28T10:58:00Z",
        time_zone="UTC",
        projection="full",
        profiles=["auditum.governance/1"],
        logical_ids=["urn:example:kinship:pentatonic-bells-03"],
        media_files=[("m0", wav_bytes, "wav", "audio/wav")],
        media_bindings=[
            {
                "media_id": "m0",
                "sha256": wav_sha,
                "byte_length": len(wav_bytes),
                "mime_type": "audio/wav",
            }
        ],
        capture_apparatus={
            "device": "Synthetic Tonal Bell Reference Generator",
            "software": "auditum-demo-synth/0.3.0",
            "sample_rate_hz": SAMPLE_RATE,
            "channels": 1,
            "bit_depth": 16,
            "sample_format": "pcm_int",
            "clock_source": "internal_rtc",
        },
        spec_revision=SPEC_REV,
        include_markdown=True,
        overwrite=True,
    )
    _set_embedded_media_meta(bdir, mf, media_id="m0", duration_ms=8000.0)

    rel_id, _ = a.append_layer(
        bdir,
        {
            "kind": "governance",
            "subtype": "media_release",
            "authority": "showcase-demo-steward",
            "media_releases": [
                {
                    "media_sha256": wav_sha,
                    "genesis_id": gid,
                    "audience": "public",
                    "authorized_by": "showcase-demo-steward",
                    "basis": "Open synthetic pentatonic bell showcase release for public browser playback",
                }
            ],
        },
        parent_ids=[gid],
        created_at="2026-12-28T11:01:00Z",
    )

    emb_obs_id, _ = a.append_layer(
        bdir,
        {
            "kind": "observation",
            "listener": {
                "type": "model",
                "id": "model:clap-kinship-encoder-demo",
                "label": "CLAP-HTSAT Embedding Encoder (synthetic 512d demo)",
                "role": "embedding_extractor",
            },
            "time_basis": "media_offset_ms",
            "media_ref": "m0",
            "listening_mode": "embedding-kinship",
            "mode_frame": {
                "family": "signal_material_machine",
                "mode_id": "embedding-kinship",
                "submodes": ["vector-projection", "acoustic-similarity"],
                "role": "primary",
                "causal_situation": "acousmatic_contextual",
                "tradition": "neural-audio-representation",
            },
            "sonic_register": "machine_signal",
            "auditory_scales": ["phrase"],
            "clock_domain": "media_sample",
            "evidence_level": "model_inferred",
            "target_kind": "media",
            "context_policy": "independent",
            "apparatus": {
                "name": "CLAP HTSAT-Unfused Pipeline",
                "model_id": "laion/clap-htsat-unfused",
                "revision": "demo-deterministic-2026-12",
                "runtime_backend": "deterministic-stdlib-projection",
                "substrate": "neural_audio_model",
                "known_blind_spots": [
                    "mean pooling collapses temporal note ordering into a single 512d point"
                ],
            },
            "input_rendition": {
                "submitted_sha256": wav_sha,
                "representation_form": "waveform",
                "sample_rate_hz": SAMPLE_RATE,
                "channels": 1,
                "start_ms": 0,
                "end_ms": 8000,
                "encoding": "pcm_s16le_mono",
                "transformations": ["window_0_8000ms", "l2_unit_normalization"],
                "binding_basis": "verified",
            },
            "claim_permissions": {
                "heard_allowed": False,
                "measured_allowed": True,
                "inferred_allowed": True,
            },
            "telemetry": {"status": "complete", "latency_ms": 48.2},
            "feature_refs": [emb_ref],
            "summary": "Extracted L2-normalized 512-dimensional float32 audio embedding with canonical JCS embedding_space identity.",
            "tiers": [
                {
                    "name": "tonal_bell_events",
                    "category": "pitch_harmony",
                    "auditory_scale": "event",
                    "feature_ref_sha256": emb_ref["sha256"],
                    "events": [
                        {
                            "label": "Ascending D-major pentatonic bell arpeggio (D4-F#4-A4-B4-D5)",
                            "start_ms": 250,
                            "end_ms": 4800,
                            "basis": "measured",
                            "value": "D4-F#4-A4-B4-D5",
                        },
                        {
                            "label": "Cadential bell descent (A4-E4-D4)",
                            "start_ms": 4850,
                            "end_ms": 7900,
                            "basis": "measured",
                            "value": "A4-E4-D4",
                        },
                    ],
                }
            ],
        },
        parent_ids=[rel_id],
        created_at="2026-12-28T11:02:00Z",
        features=[(emb_bytes, "f32", a.EMBEDDING_MIME)],
    )

    ann_id, _ = a.append_layer(
        bdir,
        {
            "kind": "annotation",
            "target_layer_ids": [emb_obs_id],
            "annotation_type": "curatorial",
            "actor": {
                "type": "human",
                "id": "human:archivist-03",
                "label": "Sound Archive Curator",
                "role": "archivist",
            },
            "title": "Kinship anchor for cross-archive cosine similarity queries",
            "tags": ["embedding", "clap-512d", "non-invertible", "bells", "kinship"],
            "evaluations": [
                {"metric": "embedding_dimensions", "value": 512},
                {"metric": "l2_norm", "value": round(l2_norm, 6)},
                {"metric": "reconstructability", "value": "non_invertible_summary"},
            ],
            "note": (
                "Compare against any other .auditum archive carrying the exact same canonical "
                "embedding_space digest using `auditum similarity` without decoding raw audio."
            ),
        },
        parent_ids=[emb_obs_id],
        created_at="2026-12-28T11:05:00Z",
    )

    out_path = DEMOS_DIR / "demo-03-clap-embedding-kinship.auditum"
    a.pack(bdir, out_path, overwrite=True)
    rep = a.verify(out_path, verify_signatures=True)
    assert rep.ok, f"demo-03 verification failed: {rep.errors}"
    assert a.authorize_export(
        out_path,
        {
            "destination_audience": "public",
            "evaluation_time": "2026-12-28T18:00:00Z",
            "public_fields_reviewed": True,
            "approved_receipts": [rel_id],
            "trusted_authorities": ["showcase-demo-steward"],
            "approved_feature": [emb_ref["sha256"]],
        },
    )
    extracted = a.extract_embeddings(out_path)
    assert len(extracted) == 1 and len(extracted[0].vector) == 512
    assert abs(a.compare_embeddings(extracted[0], extracted[0]) - 1.0) < 1e-5

    final_mf = load_container(out_path).manifest
    return {
        "id": "demo-03-clap-embedding-kinship",
        "title": "03 · CLAP 512d Embedding & Acoustic Kinship (Non-Invertible Summary)",
        "file": out_path.name,
        "kind": "archive",
        "bytes": out_path.stat().st_size,
        "sha256": hashlib.sha256(out_path.read_bytes()).hexdigest(),
        "genesis_id": final_mf["genesis_id"],
        "head_ids": final_mf["head_ids"],
        "projection": final_mf["projection"],
        "duration_ms": 8000,
        "layers": rep.layer_count,
        "signatures_verified": rep.signatures_verified,
        "features": 1,
        "profiles": final_mf["profiles"],
        "recommended_mode": "inscription",
        "embedding_space_id": extracted[0].space_id,
        "key_layers": {
            "embedding_observation": emb_obs_id,
            "curatorial_annotation": ann_id,
        },
        "summary": (
            "8s warm pentatonic bell sequence carrying an L2-normalized 512-dimensional "
            "headerless float32 embedding with canonical JCS embedding_space identity, "
            "reconstructability: non_invertible_summary, mode_frame, and verified input_rendition."
        ),
    }


def build_demo_04_signed_policy_custody(tmp: Path) -> dict[str, Any]:
    """Demo 04: Signed Policy Custody — Ed25519 Chain + Mode B auditum.policy/1 + Timestamps."""
    _, wav_bytes = synth_calibration_custody_8s()
    wav_sha = hashlib.sha256(wav_bytes).hexdigest()

    listening_md = """# Acoustic Calibration & Custody Listening Policy

This human orientation narrative remains outside the compiled auditum.policy/1
object and is committed strictly by its UTF-8 byte-range SHA-256 span.

```listening-controls-v1
policy_id: "custody:calibration-showcase-v1"
policy_version: "1.0"
allow_modes:
  - evidentiary-calibration
  - signal-inspection
claim_permissions:
  heard_allowed: false
  measured_allowed: true
  inferred_allowed: true
  speculative_allowed: false
  must_include_undetermined: true
forbidden_extractions:
  - speech_transcript
  - speaker_biometrics
  - affect
media_policy:
  allowed_statuses: [embedded, external, withheld, absent]
  max_window_ms: 10000
  require_speech_free: true
  require_media_binding: true
feature_policy:
  max_reidentification_risk: low
  forbid_reconstructable_features: true
custody_policy:
  require_signed_governance: true
  require_signed_observations: true
  require_snapshot_attestation: true
  require_timestamps: true
```

Trailing stewardship commitment preserved only as a hash span.
"""
    compiled = a.compile_listening_markdown(listening_md)
    pol_doc = compiled["policy"]
    source_sha = compiled["source_document_sha256"]
    profile_sha = compiled["policy_profile_sha256"]

    bdir = tmp / "demo-04.auditum.d"
    _, mf, gid = a.init_bundle(
        bdir,
        subject="Ed25519-signed acoustic calibration & custody chain (8s, Mode B policy capsule)",
        created_at="2026-12-28T14:00:00Z",
        occurred_at="2026-12-28T13:59:50Z",
        time_zone="UTC",
        projection="full",
        profiles=["auditum.governance/1"],
        logical_ids=["urn:example:custody:calibration-chain-04"],
        media_files=[("m0", wav_bytes, "wav", "audio/wav")],
        media_bindings=[
            {
                "media_id": "m0",
                "sha256": wav_sha,
                "byte_length": len(wav_bytes),
                "mime_type": "audio/wav",
            }
        ],
        capture_apparatus={
            "device": "Custody Reference Recorder (synthetic demo)",
            "software": "auditum-demo-synth/0.3.0",
            "sample_rate_hz": SAMPLE_RATE,
            "channels": 1,
            "bit_depth": 16,
            "sample_format": "pcm_int",
            "clock_source": "gps_pps",
        },
        spec_revision=SPEC_REV,
        include_markdown=True,
        overwrite=True,
    )
    mf = _set_embedded_media_meta(
        bdir, mf, media_id="m0", duration_ms=8000.0, role="preservation_master"
    )
    mf = _sign_genesis_layer(
        bdir,
        mf,
        gid,
        signed_at="2026-12-28T14:00:02Z",
        purpose="custody",
        timestamps=[
            {
                "standard": "rfc3161",
                "digest_alg": "sha256",
                "target": "layer",
                "token_b64": _make_fake_rfc3161_token("demo-04-genesis"),
                "tsa_uri": DEMO_TSA_URI,
            }
        ],
    )

    # Build the 3 custody layers cleanly before sealing so Mode B's
    # custody_policy.require_snapshot_attestation is verified on the complete chain.
    append_raw = a.append_layer.__wrapped__

    # Layer 2: Signed governance policy_ref carrying compiled auditum.policy/1 in Mode B disclosure
    pol_disc = {
        "schema": "auditum.disclosure/1",
        "audience": "public",
        "category": "policy_constraints",
        "created_at": "2026-12-28T14:00:05Z",
        "payload": pol_doc,
        "retention_note": "Self-contained Mode B policy capsule targeting public inspection; strippable without breaking layer hashes.",
    }
    pol_disc_sha = a.sha256_jcs_hex(pol_disc)
    pol_layer_id, _ = append_raw(
        bdir,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "custody-steward:demo-lab",
            "policy_id": pol_doc["policy_id"],
            "policy_sha256": source_sha,
            "policy_profile_sha256": profile_sha,
            "policy_grammar": "listening-controls-v1",
            "commitment_count": len(pol_doc.get("commitment_spans", [])),
            "rule_outcomes": [
                {
                    "rule_id": "media_policy.require_speech_free",
                    "outcome": "screened_negative",
                    "gate": "input",
                    "target_media_ids": ["m0"],
                },
                {
                    "rule_id": "media_policy.require_media_binding",
                    "outcome": "passed",
                    "gate": "seal",
                },
            ],
            "content_included": False,
        },
        parent_ids=[gid],
        created_at="2026-12-28T14:00:05Z",
        disclosures=[pol_disc],
        signing_private_key=TEST_ED25519_SEED,
        signer_label=TEST_SIGNER_LABEL,
        signature_purpose="governance",
        signature_timestamps=[
            {
                "standard": "rfc3161",
                "digest_alg": "sha256",
                "target": "layer",
                "token_b64": _make_fake_rfc3161_token("demo-04-policy-ref"),
                "tsa_uri": DEMO_TSA_URI,
            }
        ],
    )

    # Layer 3: Signed governance media_release authorizing public playback of synthetic calibration audio
    rel_id, _ = append_raw(
        bdir,
        {
            "kind": "governance",
            "subtype": "media_release",
            "authority": "custody-steward:demo-lab",
            "media_releases": [
                {
                    "media_sha256": wav_sha,
                    "genesis_id": gid,
                    "audience": "public",
                    "authorized_by": "custody-steward:demo-lab",
                    "basis": "Public custody showcase release for synthetic calibration audio",
                }
            ],
        },
        parent_ids=[pol_layer_id],
        created_at="2026-12-28T14:00:07Z",
        signing_private_key=TEST_ED25519_SEED,
        signer_label=TEST_SIGNER_LABEL,
        signature_purpose="governance",
        signature_timestamps=[
            {
                "standard": "rfc3161",
                "digest_alg": "sha256",
                "target": "layer",
                "token_b64": _make_fake_rfc3161_token("demo-04-media-release"),
                "tsa_uri": DEMO_TSA_URI,
            }
        ],
    )

    # Layer 4: Signed observation descending strictly from policy_ref (sample-accurate timing)
    obs_id, mf_after_obs = append_raw(
        bdir,
        {
            "kind": "observation",
            "listener": {
                "type": "sensor",
                "id": "sensor:custody-calibrator-04",
                "label": "Sample-Accurate Calibration Verifier",
                "role": "forensic_examiner",
            },
            "time_basis": "media_sample",
            "media_ref": "m0",
            "listening_mode": "evidentiary-calibration",
            "orientation_sha256": source_sha,
            "policy_layer_ids": [pol_layer_id],
            "mode_frame": {
                "family": "critical_evidentiary_sovereign",
                "mode_id": "evidentiary-calibration",
                "submodes": ["sample-alignment", "custody-verification"],
                "role": "archival",
                "causal_situation": "visualized_identified",
                "tradition": "forensic-audio-archiving",
            },
            "sonic_register": "machine_signal",
            "auditory_scales": ["event"],
            "clock_domain": "media_sample",
            "evidence_level": "instrument_measured",
            "claim_permissions": {
                "heard_allowed": False,
                "measured_allowed": True,
                "inferred_allowed": True,
                "speculative_allowed": False,
                "must_include_undetermined": True,
            },
            "apparatus": {
                "name": "Auditum Reference Sample Verifier",
                "substrate": "dsp_deterministic",
                "known_blind_spots": ["cannot verify external physical microphone placement"],
            },
            "summary": "Verified 1 kHz alignment pip, 440 Hz reference tone, and speech-free cadence pulses under active custody policy.",
            "tiers": [
                {
                    "name": "calibration_markers",
                    "category": "signal_measurement",
                    "auditory_scale": "event",
                    "events": [
                        {
                            "label": "1000 Hz alignment pip",
                            "start_sample": int(0.20 * SAMPLE_RATE),
                            "end_sample": int(0.65 * SAMPLE_RATE),
                            "basis": "measured",
                            "value": 1000.0,
                            "unit": "Hz",
                        },
                        {
                            "label": "440 Hz reference tone",
                            "start_sample": int(1.00 * SAMPLE_RATE),
                            "end_sample": int(2.60 * SAMPLE_RATE),
                            "basis": "measured",
                            "value": 440.0,
                            "unit": "Hz",
                        },
                        {
                            "label": "Speech-free rhythmic cadence test pulses (8 pulses)",
                            "start_sample": int(3.15 * SAMPLE_RATE),
                            "end_sample": int(6.48 * SAMPLE_RATE),
                            "basis": "measured",
                            "value": 8,
                            "unit": "pulses",
                        },
                        {
                            "label": "Closing custody reference chime",
                            "start_sample": int(6.95 * SAMPLE_RATE),
                            "end_sample": int(7.75 * SAMPLE_RATE),
                            "basis": "measured",
                            "value": 523.25,
                            "unit": "Hz",
                        },
                    ],
                },
                {
                    "name": "custody_limits",
                    "category": "undetermined_limits",
                    "events": [
                        {
                            "label": "external_tsa_online_revalidation",
                            "basis": "undetermined",
                            "value_status": "unavailable",
                            "absence_reason": "Offline verification checks signature math and timestamp structure without contacting remote TSA endpoints.",
                        }
                    ],
                },
            ],
        },
        parent_ids=[rel_id],
        created_at="2026-12-28T14:00:10Z",
        signing_private_key=TEST_ED25519_SEED,
        signer_label=TEST_SIGNER_LABEL,
        signature_purpose="attestation",
        signature_timestamps=[
            {
                "standard": "rfc3161",
                "digest_alg": "sha256",
                "target": "layer",
                "token_b64": _make_fake_rfc3161_token("demo-04-observation"),
                "tsa_uri": DEMO_TSA_URI,
            }
        ],
    )

    # Layer 4: Signed sole-head snapshot_attestation sealing manifest state
    snap_sha = snapshot_digest(mf_after_obs, [obs_id])
    att_id, _ = append_raw(
        bdir,
        {
            "kind": "governance",
            "subtype": "snapshot_attestation",
            "authority": "custody-steward:demo-lab",
            "snapshot_sha256": snap_sha,
            "note": "Sole-head snapshot attestation binding media_bindings, policy_ref, and calibration observation.",
        },
        parent_ids=[obs_id],
        created_at="2026-12-28T14:00:15Z",
        signing_private_key=TEST_ED25519_SEED,
        signer_label=TEST_SIGNER_LABEL,
        signature_purpose="custody",
        signature_timestamps=[
            {
                "standard": "rfc3161",
                "digest_alg": "sha256",
                "target": "layer",
                "token_b64": _make_fake_rfc3161_token("demo-04-snapshot-attestation"),
                "tsa_uri": DEMO_TSA_URI,
            }
        ],
    )

    out_path = DEMOS_DIR / "demo-04-signed-policy-custody.auditum"
    a.pack(bdir, out_path, overwrite=True)

    # Verify Mode B (self-contained disclosure), Mode A (external LISTENING.md), and public export authorization
    rep_b = a.verify(out_path, verify_signatures=True)
    assert rep_b.ok, f"demo-04 Mode B verification failed: {rep_b.errors}"
    assert rep_b.signatures_verified == 5
    assert rep_b.current_snapshot is True
    assert rep_b.policy_conformance is not None
    assert rep_b.policy_conformance["status"] == "conformant"

    rep_a = a.verify(out_path, verify_signatures=True, policies=[listening_md])
    assert rep_a.ok, f"demo-04 Mode A verification failed: {rep_a.errors}"
    assert rep_a.policy_conformance["status"] == "conformant"

    assert a.authorize_export(
        out_path,
        {
            "destination_audience": "public",
            "evaluation_time": "2026-12-28T18:00:00Z",
            "public_fields_reviewed": True,
            "approved_receipts": [rel_id],
            "trusted_authorities": ["custody-steward:demo-lab"],
            "approved_disclosure": [pol_disc_sha],
        },
    )

    final_mf = load_container(out_path).manifest
    return {
        "id": "demo-04-signed-policy-custody",
        "title": "04 · Signed Policy & Custody Chain (Ed25519, auditum.policy/1 & Timestamps)",
        "file": out_path.name,
        "kind": "archive",
        "bytes": out_path.stat().st_size,
        "sha256": hashlib.sha256(out_path.read_bytes()).hexdigest(),
        "genesis_id": final_mf["genesis_id"],
        "head_ids": final_mf["head_ids"],
        "projection": final_mf["projection"],
        "duration_ms": 8000,
        "layers": rep_b.layer_count,
        "signatures_verified": rep_b.signatures_verified,
        "features": 0,
        "profiles": final_mf["profiles"],
        "recommended_mode": "trajectory",
        "policy_id": pol_doc["policy_id"],
        "policy_conformance": rep_b.policy_conformance["status"],
        "current_snapshot": rep_b.current_snapshot,
        "key_layers": {
            "policy_ref": pol_layer_id,
            "calibration_observation": obs_id,
            "snapshot_attestation": att_id,
        },
        "summary": (
            "8s acoustic calibration tone and speech-free cadence sequence with 5 verified Ed25519 "
            "signatures + RFC 3161 timestamp metadata, public media_release, Mode B compiled "
            "auditum.policy/1 disclosure, policy_layer_ids ancestor proof, and signed sole-head snapshot attestation."
        ),
    }


def build_demo_05_playing_absence(tmp: Path) -> dict[str, Any]:
    """Demo 05: Playing Absence — Zero-Audio Pre-Capture Refusal & Coded Silence."""
    quiet_policy_md = """# Domestic Quiet-Hours & Speech-Privacy Orientation

Personal domestic boundary notes stay outside the compiled policy and are
committed strictly as UTF-8 hash spans.

```listening-controls-v1
policy_id: "covenant:quiet-hours-speech-privacy-v1"
policy_version: "1.0"
allow_modes:
  - sovereign
  - coded-silence
claim_permissions:
  heard_allowed: false
  measured_allowed: false
  inferred_allowed: false
  speculative_allowed: false
forbidden_extractions:
  - speech_transcript
  - speaker_identity
  - speaker_biometrics
  - inline_audio
media_policy:
  allowed_statuses: [absent, withheld]
  quiet_hours_utc:
    - start_hour: 22
      end_hour: 6
  require_speech_free: true
opacity_and_silence:
  forbid_policy_prose_in_public_layers: true
  coded_silence_default_outcome: refuse
  require_attributed_refusal: true
  require_coded_silence_on_violation: true
redaction_policy:
  allowed_projections: [absent, redacted]
```

End of private orientation prose.
"""
    compiled = a.compile_listening_markdown(quiet_policy_md)
    pol_doc = compiled["policy"]
    source_sha = compiled["source_document_sha256"]
    profile_sha = compiled["policy_profile_sha256"]

    # Confirm Gate 1 PolicyEnforcer itself refuses 23:15 UTC + speech detected!
    gate_res = a.PolicyEnforcer([compiled]).check_input_window(
        occurred_at="2026-12-28T23:15:00Z",
        duration_ms=10000,
        speech_detected=True,
    )
    assert gate_res["allowed"] is False
    assert gate_res["recommended_outcome"] == "refuse"

    bdir = tmp / "demo-05.auditum.d"
    _, _, gid = a.init_bundle(
        bdir,
        subject="Pre-capture refusal & coded silence under quiet-hours speech-privacy policy (0 audio bytes)",
        created_at="2026-12-28T23:15:00Z",
        occurred_at="2026-12-28T23:15:00Z",
        time_zone="UTC",
        projection="absent",
        profiles=["auditum.governance/1"],
        logical_ids=["urn:example:governance:quiet-hours-refusal-05"],
        media_entries=[],
        media_absence={
            "absence_kind": "refused",
            "subject": "domestic_night_capture_window",
            "attributed_to": "covenant:quiet-hours-speech-privacy-v1",
            "note": (
                "Pre-capture gate refused recording before buffer persistence: "
                "23:15 UTC falls inside quiet_hours_utc (22:00-06:00) and ambient speech detector triggered."
            ),
        },
        spec_revision=SPEC_REV,
        include_markdown=True,
        overwrite=True,
    )

    quiet_policy_path = DEMOS_DIR / "quiet-hours.listening.md"
    quiet_policy_path.write_bytes(quiet_policy_md.encode("utf-8"))

    pol_layer_id, _ = a.append_layer(
        bdir,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "local-capture-gate",
            "policy_id": pol_doc["policy_id"],
            "policy_sha256": source_sha,
            "policy_profile_sha256": profile_sha,
            "policy_grammar": "listening-controls-v1",
            "commitment_count": len(pol_doc.get("commitment_spans", [])),
            "rules_applied": [
                "quiet-hours-utc-22-06",
                "require-speech-free",
            ],
            "rule_outcomes": [
                {
                    "rule_id": "media_policy.quiet_hours_utc",
                    "outcome": "refused",
                    "control_id": "quiet-hours-22-06",
                    "gate": "input_window",
                },
                {
                    "rule_id": "media_policy.require_speech_free",
                    "outcome": "refused",
                    "control_id": "vad-speech-block",
                    "gate": "input_window",
                },
            ],
            "content_included": False,
        },
        parent_ids=[gid],
        created_at="2026-12-28T23:15:00Z",
    )

    route_id, _ = a.append_layer(
        bdir,
        {
            "kind": "governance",
            "subtype": "route_decision",
            "authority": "local-capture-gate",
            "policy_layer_id": pol_layer_id,
            "policy_sha256": source_sha,
            "gate": "pre_capture_privacy_gate",
            "control_ids": ["quiet-hours-22-06", "vad-speech-block"],
            "outcome": "refuse",
            "subject": "ambient_microphone_stream",
            "mode_chain": ["sovereign", "coded-silence"],
            "claim_permissions": {
                "heard_allowed": False,
                "measured_allowed": False,
                "inferred_allowed": False,
                "speculative_allowed": False,
            },
            "reason": (
                "Entered coded silence before audio capture: UTC 23:15 falls inside quiet hours "
                "and pre-buffer voice-activity screening detected speech."
            ),
            "content_included": False,
        },
        parent_ids=[pol_layer_id],
        created_at="2026-12-28T23:15:01Z",
    )

    refusal_id, _ = a.append_layer(
        bdir,
        {
            "kind": "governance",
            "subtype": "refusal",
            "authority": "local-capture-gate",
            "policy_layer_id": pol_layer_id,
            "policy_sha256": source_sha,
            "gate": "pre_capture_privacy_gate",
            "control_ids": ["quiet-hours-22-06", "vad-speech-block"],
            "absence_kind": "refused",
            "attributed_to": "covenant:quiet-hours-speech-privacy-v1",
            "reason": (
                "Zero audio bytes captured or stored. Record preserves the auditable refusal "
                "and policy digest without leaking private domestic conversation."
            ),
            "content_included": False,
        },
        parent_ids=[route_id],
        created_at="2026-12-28T23:15:02Z",
    )

    out_path = DEMOS_DIR / "demo-05-playing-absence-refusal.auditum"
    a.pack(bdir, out_path, overwrite=True)
    rep = a.verify(out_path, verify_signatures=True)
    assert rep.ok, f"demo-05 structural verification failed: {rep.errors}"
    assert rep.media_count == 0
    rep_pol = a.verify(out_path, verify_signatures=True, policies=[quiet_policy_path])
    assert rep_pol.ok, f"demo-05 Mode A policy verification failed: {rep_pol.errors}"
    assert rep_pol.policy_conformance is not None
    assert rep_pol.policy_conformance["status"] == "conformant"
    assert a.authorize_export(
        out_path,
        {
            "destination_audience": "public",
            "evaluation_time": "2026-12-28T23:30:00Z",
            "public_fields_reviewed": True,
            "policies": [quiet_policy_path],
        },
    )

    final_mf = load_container(out_path).manifest
    return {
        "id": "demo-05-playing-absence-refusal",
        "title": "05 · Playing Absence (Zero-Audio Pre-Capture Refusal & Coded Silence)",
        "file": out_path.name,
        "kind": "archive",
        "bytes": out_path.stat().st_size,
        "sha256": hashlib.sha256(out_path.read_bytes()).hexdigest(),
        "genesis_id": final_mf["genesis_id"],
        "head_ids": final_mf["head_ids"],
        "projection": final_mf["projection"],
        "duration_ms": 0,
        "layers": rep.layer_count,
        "signatures_verified": rep.signatures_verified,
        "features": 0,
        "profiles": final_mf["profiles"],
        "recommended_mode": "absence",
        "policy_id": pol_doc["policy_id"],
        "external_policy_file": quiet_policy_path.name,
        "policy_conformance": rep_pol.policy_conformance["status"],
        "key_layers": {
            "policy_ref": pol_layer_id,
            "route_decision": route_id,
            "refusal": refusal_id,
        },
        "summary": (
            "Zero-audio-byte encounter demonstrating pre-capture governance refusal and "
            "coded-silence route_decision under an external quiet-hours and speech-privacy "
            "LISTENING.md policy (Mode A high-opacity verification)."
        ),
    }


def build_demo_06_listening_score(demos: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Demo 06: Tier 2 auditum.collection/1 listening_score with coded_silence & surface_absence."""
    d1 = demos["demo-01"]
    d2 = demos["demo-02"]
    d3 = demos["demo-03"]
    d5 = demos["demo-05"]
    withheld_gid = "sha256:" + hashlib.sha256(b"demo-06:withheld-dawn-take").hexdigest()

    doc: dict[str, Any] = {
        "schema": "auditum.collection/1",
        "collection_id": "showcase:dawn-to-silence-score-2026",
        "collection_kind": "listening_score",
        "missing_member_policy": "surface_absence",
        "title": "Dawn Chorus to Coded Silence — Four-Movement Listening Score",
        "description": (
            "Tier 2 auditum.collection/1 listening score composing showcase .auditum encounters "
            "across sound, listening, text, and coded_silence tracks while honestly surfacing "
            "a withheld member."
        ),
        "created_at": "2026-12-28T16:00:00Z",
        "profiles": ["auditum.collection/1", "auditum.acoulogy/1"],
        "members": [
            {
                "genesis_id": d1["genesis_id"],
                "status": "present",
                "head_ids": d1["head_ids"],
                "role": "movement_1_bioacoustics",
                "offset_ms": 0,
                "duration_ms": 10000,
                "relative_path": d1["file"],
            },
            {
                "genesis_id": d2["genesis_id"],
                "status": "present",
                "head_ids": d2["head_ids"],
                "role": "movement_2_acoulogy",
                "offset_ms": 9500,
                "duration_ms": 10000,
                "relative_path": d2["file"],
            },
            {
                "genesis_id": d3["genesis_id"],
                "status": "present",
                "head_ids": d3["head_ids"],
                "role": "movement_3_bells",
                "offset_ms": 19500,
                "duration_ms": 8000,
                "relative_path": d3["file"],
            },
            {
                "genesis_id": withheld_gid,
                "status": "withheld",
                "absence_reason": "Field take withheld pending community consent review; surfaced honestly on the score timeline.",
                "role": "movement_3b_withheld_interlude",
                "offset_ms": 27500,
                "duration_ms": 3000,
            },
            {
                "genesis_id": d5["genesis_id"],
                "status": "present",
                "head_ids": d5["head_ids"],
                "role": "movement_4_refusal",
                "offset_ms": 30500,
                "duration_ms": 4000,
                "relative_path": d5["file"],
            },
        ],
        "score_tracks": [
            {
                "track_id": "sound-main",
                "kind": "sound",
                "label": "Primary Acoustic Field",
                "gain_db": 0.0,
                "pan": 0.0,
                "cues": [
                    {
                        "cue_id": "cue-dawn-chorus",
                        "start_ms": 0,
                        "end_ms": 10000,
                        "member_genesis_id": d1["genesis_id"],
                        "media_id": "m0",
                        "source_start_ms": 0,
                        "source_end_ms": 10000,
                        "fade_in_ms": 200,
                        "fade_out_ms": 500,
                    },
                    {
                        "cue_id": "cue-metallic-acoulogy",
                        "start_ms": 9500,
                        "end_ms": 19500,
                        "member_genesis_id": d2["genesis_id"],
                        "media_id": "m0",
                        "source_start_ms": 0,
                        "source_end_ms": 10000,
                        "fade_in_ms": 400,
                        "fade_out_ms": 600,
                        "automation": [
                            {
                                "parameter": "gain_db",
                                "points": [
                                    {"at_ms": 9500, "value": -6.0},
                                    {"at_ms": 14000, "value": 0.0},
                                    {"at_ms": 19500, "value": -3.0},
                                ],
                            }
                        ],
                    },
                    {
                        "cue_id": "cue-pentatonic-bells",
                        "start_ms": 19500,
                        "end_ms": 27500,
                        "member_genesis_id": d3["genesis_id"],
                        "media_id": "m0",
                        "source_start_ms": 0,
                        "source_end_ms": 8000,
                        "fade_in_ms": 250,
                        "fade_out_ms": 400,
                    },
                    {
                        "cue_id": "cue-withheld-interlude",
                        "start_ms": 27500,
                        "end_ms": 30500,
                        "member_genesis_id": withheld_gid,
                        "absence_reason": "Withheld field take: sound suppressed and absence surfaced without fabricating silence.",
                    },
                ],
            },
            {
                "track_id": "coded-silence-gate",
                "kind": "coded_silence",
                "label": "Coded Silence Override",
                "cues": [
                    {
                        "cue_id": "cs-mid-transition",
                        "start_ms": 10500,
                        "end_ms": 12500,
                        "overrides_sound": True,
                        "absence_reason": "Intentional 2s coded silence between dawn chorus and metallic continuant without skipping playhead time.",
                    },
                    {
                        "cue_id": "cs-quiet-hours-coda",
                        "start_ms": 30500,
                        "end_ms": 34500,
                        "member_genesis_id": d5["genesis_id"],
                        "layer_id": d5["key_layers"]["route_decision"],
                        "overrides_sound": True,
                        "absence_reason": "Quiet-hours pre-capture refusal coda (zero audio bytes).",
                    },
                ],
            },
            {
                "track_id": "listening-overlay",
                "kind": "listening",
                "label": "Synchronized Observation Passes",
                "cues": [
                    {
                        "cue_id": "obs-dispute-window",
                        "start_ms": 6400,
                        "end_ms": 8600,
                        "member_genesis_id": d1["genesis_id"],
                        "layer_id": d1["key_layers"]["dispute"],
                        "text": "Open dispute: model merges overlapping duet at 6.4-8.6s.",
                    },
                    {
                        "cue_id": "obs-swarm-window",
                        "start_ms": 12500,
                        "end_ms": 18500,
                        "member_genesis_id": d2["genesis_id"],
                        "layer_id": d2["key_layers"]["ear_swarm_pass"],
                        "text": "Ear swarm aligns DSP spectral flux with reduced-listening allure.",
                    },
                ],
            },
            {
                "track_id": "program-notes",
                "kind": "text",
                "label": "Score Annotations",
                "cues": [
                    {
                        "cue_id": "txt-1",
                        "start_ms": 0,
                        "end_ms": 10000,
                        "text": "I. Cloud-forest dawn chorus (GPS stripped via projection receipt).",
                    },
                    {
                        "cue_id": "txt-2",
                        "start_ms": 10500,
                        "end_ms": 12500,
                        "text": "Coded silence window active: audio cues muted while clock continues.",
                    },
                    {
                        "cue_id": "txt-3",
                        "start_ms": 27500,
                        "end_ms": 30500,
                        "text": "Withheld member surfaced explicitly under missing_member_policy: surface_absence.",
                    },
                ],
            },
        ],
    }

    a.validate_collection(doc)
    # Verify coded silence override at t=11500ms and absent-member surfacing at t=28500ms!
    st_cs = a.evaluate_score_at_time(doc, 11500)
    assert st_cs["coded_silence_active"] is True
    assert st_cs["sound_overridden_by_coded_silence"] is True
    assert st_cs["audible_sound_cues"] == []
    assert len(st_cs["suppressed_sound_cues"]) == 1

    st_abs = a.evaluate_score_at_time(doc, 28500)
    assert st_abs["audible_sound_cues"] == []
    assert len(st_abs["absent_sound_cues"]) == 1
    assert st_abs["absent_sound_cues"][0]["member_status"] == "withheld"

    out_path = DEMOS_DIR / "demo-06-listening-score.collection.json"
    out_bytes = (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    out_path.write_bytes(out_bytes)
    return {
        "id": "demo-06-listening-score",
        "title": "06 · Listening Score Collection (Coded Silence & Surface Absence)",
        "file": out_path.name,
        "kind": "collection",
        "collection_kind": "listening_score",
        "collection_id": doc["collection_id"],
        "bytes": len(out_bytes),
        "sha256": hashlib.sha256(out_bytes).hexdigest(),
        "duration_ms": int(a.score_duration_ms(doc)),
        "members": len(doc["members"]),
        "summary": (
            "Tier 2 auditum.collection/1 listening score combining sound, listening, text, "
            "and coded_silence tracks with honest surface_absence handling for a withheld member."
        ),
    }


def build_demo_07_session_weave(demos: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Demo 07: Tier 2 auditum.collection/1 session_weave with moves[], ties[], forgotten & withheld members."""
    d1 = demos["demo-01"]
    d2 = demos["demo-02"]
    d3 = demos["demo-03"]
    d4 = demos["demo-04"]
    d5 = demos["demo-05"]
    forgotten_gid = "sha256:" + hashlib.sha256(b"demo-07:forgotten-participant-encounter").hexdigest()
    withheld_gid = "sha256:" + hashlib.sha256(b"demo-07:withheld-speech-segment").hexdigest()

    doc: dict[str, Any] = {
        "schema": "auditum.collection/1",
        "collection_id": "showcase:multi-role-session-weave-2026",
        "collection_kind": "session_weave",
        "missing_member_policy": "surface_absence",
        "title": "Multi-Role Listening Session Weave (Moves, Cross-Encounter Ties & Honest Forgetting)",
        "description": (
            "Tier 2 auditum.collection/1 session weave linking five verified showcase encounters "
            "alongside one forgotten encounter and one withheld encounter across listening, "
            "reasoning, sounding, decision, and evaluation moves."
        ),
        "created_at": "2026-12-28T16:10:00Z",
        "profiles": ["auditum.collection/1", "auditum.governance/1", "auditum.acoulogy/1"],
        "members": [
            {
                "genesis_id": d1["genesis_id"],
                "status": "present",
                "head_ids": d1["head_ids"],
                "role": "field_bioacoustics",
                "relative_path": d1["file"],
            },
            {
                "genesis_id": d2["genesis_id"],
                "status": "present",
                "head_ids": d2["head_ids"],
                "role": "acoulogy_swarm",
                "relative_path": d2["file"],
            },
            {
                "genesis_id": d3["genesis_id"],
                "status": "present",
                "head_ids": d3["head_ids"],
                "role": "embedding_kinship_anchor",
                "relative_path": d3["file"],
            },
            {
                "genesis_id": d4["genesis_id"],
                "status": "present",
                "head_ids": d4["head_ids"],
                "role": "signed_custody_calibration",
                "relative_path": d4["file"],
            },
            {
                "genesis_id": d5["genesis_id"],
                "status": "present",
                "head_ids": d5["head_ids"],
                "role": "quiet_hours_refusal",
                "relative_path": d5["file"],
            },
            {
                "genesis_id": forgotten_gid,
                "status": "forgotten",
                "absence_reason": "Pruned following participant withdrawal receipt; preserved as an explicit tombstoned member under surface_absence.",
                "role": "pruned_field_interview",
            },
            {
                "genesis_id": withheld_gid,
                "status": "withheld",
                "absence_reason": "Ambient speech window withheld prior to export review.",
                "role": "withheld_room_check",
            },
        ],
        "ties": [
            {
                "from_genesis_id": d1["genesis_id"],
                "to_genesis_id": d2["genesis_id"],
                "from_layer_id": d1["key_layers"]["dispute"],
                "to_layer_id": d2["key_layers"]["ear_swarm_pass"],
                "from_time_range_ms": [6400, 8600],
                "to_time_range_ms": [400, 8800],
                "relation_type": "methodological_contrast",
                "note": "Compares open human-vs-model species dispute with causal ear_swarm multi-mode reconciliation.",
            },
            {
                "from_genesis_id": d2["genesis_id"],
                "to_genesis_id": d3["genesis_id"],
                "from_layer_id": d2["key_layers"]["dsp_pass"],
                "to_layer_id": d3["key_layers"]["embedding_observation"],
                "from_time_range_ms": [0, 10000],
                "to_time_range_ms": [0, 8000],
                "relation_type": "representation_kinship",
                "note": "Contrasts [120, 48] low_res_spectral tensor with 512d non_invertible_summary embedding.",
            },
            {
                "from_genesis_id": d4["genesis_id"],
                "to_genesis_id": d5["genesis_id"],
                "from_layer_id": d4["key_layers"]["policy_ref"],
                "to_layer_id": d5["key_layers"]["route_decision"],
                "relation_type": "policy_boundary_pair",
                "note": "Pairs a conformant signed capture chain with a pre-capture quiet-hours refusal under auditum.policy/1.",
            },
            {
                "from_genesis_id": d5["genesis_id"],
                "to_genesis_id": forgotten_gid,
                "relation_type": "absence_lineage",
                "note": "Distinguishes pre-capture refusal (never recorded) from post-capture forgetting (pruned with tombstone).",
            },
        ],
        "moves": [
            {
                "move_id": "m-01-listen",
                "role": "listening",
                "timestamp": "2026-12-28T05:50:00Z",
                "genesis_id": d1["genesis_id"],
                "layer_id": d1["key_layers"]["model_observation"],
                "summary": "Independent 16 kHz bioacoustics classifier pass over dawn-chorus encounter.",
            },
            {
                "move_id": "m-02-reason",
                "role": "reasoning",
                "timestamp": "2026-12-28T06:18:00Z",
                "genesis_id": d1["genesis_id"],
                "layer_id": d1["key_layers"]["dispute"],
                "summary": "Field ornithologist opens non-destructive dispute over overlapping canopy duet at 6.4-8.6s.",
            },
            {
                "move_id": "m-03-sound",
                "role": "sounding",
                "timestamp": "2026-12-28T09:00:00Z",
                "genesis_id": d2["genesis_id"],
                "layer_id": d2["key_layers"]["morphological_pass"],
                "summary": "Acousmatic metallic strike and harmonic wash registered with spectral tensor and reduced listening.",
            },
            {
                "move_id": "m-04-evaluate",
                "role": "evaluation",
                "timestamp": "2026-12-28T11:05:00Z",
                "genesis_id": d3["genesis_id"],
                "layer_id": d3["key_layers"]["curatorial_annotation"],
                "summary": "512d unit-L2 embedding validated for cross-archive cosine kinship queries.",
            },
            {
                "move_id": "m-05-custody",
                "role": "decision",
                "timestamp": "2026-12-28T14:00:15Z",
                "genesis_id": d4["genesis_id"],
                "layer_id": d4["key_layers"]["snapshot_attestation"],
                "decision_outcome": "proceed",
                "summary": "Ed25519 custody chain and Mode B policy_constraints verified with sole-head snapshot attestation.",
            },
            {
                "move_id": "m-06-refuse",
                "role": "decision",
                "timestamp": "2026-12-28T23:15:02Z",
                "genesis_id": d5["genesis_id"],
                "layer_id": d5["key_layers"]["refusal"],
                "decision_outcome": "refuse",
                "summary": "Pre-capture privacy gate enters coded silence during UTC quiet hours; zero audio written.",
            },
        ],
    }

    a.validate_collection(doc)
    out_path = DEMOS_DIR / "demo-07-session-weave.collection.json"
    out_bytes = (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    out_path.write_bytes(out_bytes)
    return {
        "id": "demo-07-session-weave",
        "title": "07 · Session Weave Collection (Moves, Ties & Forgotten/Withheld Members)",
        "file": out_path.name,
        "kind": "collection",
        "collection_kind": "session_weave",
        "collection_id": doc["collection_id"],
        "bytes": len(out_bytes),
        "sha256": hashlib.sha256(out_bytes).hexdigest(),
        "members": len(doc["members"]),
        "moves": len(doc["moves"]),
        "ties": len(doc["ties"]),
        "summary": (
            "Tier 2 auditum.collection/1 session weave tracking multi-role moves, "
            "cross-encounter ties, and explicit forgotten/withheld members."
        ),
    }


def main() -> int:
    if not a.has_crypto():
        print(
            "ERROR: optional 'cryptography' package is required to sign demo-04. "
            "Run with packages/auditum-py/.venv/bin/python demos/generate_demos.py",
            file=sys.stderr,
        )
        return 1

    DEMOS_DIR.mkdir(parents=True, exist_ok=True)
    pub_raw = a.public_key_from_private(TEST_ED25519_SEED)

    with tempfile.TemporaryDirectory(prefix="auditum-demos-") as tmp_str:
        tmp = Path(tmp_str)
        d1 = build_demo_01_bioacoustics(tmp)
        d2 = build_demo_02_acoulogy(tmp)
        d3 = build_demo_03_clap_kinship(tmp)
        d4 = build_demo_04_signed_policy_custody(tmp)
        d5 = build_demo_05_playing_absence(tmp)

    demos_map = {
        "demo-01": d1,
        "demo-02": d2,
        "demo-03": d3,
        "demo-04": d4,
        "demo-05": d5,
    }
    d6 = build_demo_06_listening_score(demos_map)
    d7 = build_demo_07_session_weave(demos_map)

    index_doc = {
        "schema": "auditum.demos-index/1",
        "spec_revision": SPEC_REV,
        "auditum_py_version": a.__version__,
        "test_ed25519_public_key_b64url": a.encode_public_key_b64url(pub_raw),
        "test_ed25519_key_fingerprint": a.key_fingerprint(pub_raw),
        "test_ed25519_note": "RFC 8032 Section 7.1 TEST 1 public test keypair; showcase only, never use in production.",
        "archives": [
            {k: v for k, v in item.items() if k != "key_layers"}
            for item in (d1, d2, d3, d4, d5)
        ],
        "collections": [d6, d7],
    }

    index_path = DEMOS_DIR / "demos-index.json"
    index_path.write_bytes((json.dumps(index_doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))

    print("Generated and verified Auditum Record v1.0-draft3 showcase demos:")
    for item in (d1, d2, d3, d4, d5):
        print(
            f"  [OK] {item['file']} ({item['bytes']:,} B, {item['duration_ms']}ms, "
            f"{item['layers']} layers, {item['signatures_verified']} sigs, proj={item['projection']})"
        )
    for item in (d6, d7):
        print(
            f"  [OK] {item['file']} ({item['bytes']:,} B, {item['collection_kind']}, "
            f"{item['members']} members)"
        )
    print(f"  [OK] {index_path.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

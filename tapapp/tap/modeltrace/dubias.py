"""Dubias 上游检测器（Python 移植，逐行对齐 Ikaleio/dubias@c8bccf9）。

对齐对象：
  shared/fingerprint-core.js   （parse/hellinger/ordered block）
  shared/positional.ts         （102 维位置核 + 220 维序列特征 + 751 维 LDA 判别）
  shared/shared-detector.ts    （transform/baseline/LDA/kNN/ranking/校准/形态闸）
  shared/detector-codec.ts     （shared_detector.bin 解码）

端口差异仅在数值后端：全部用 float64 numpy 复算，校验时与 node 结果逐条对齐。
"""
from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np

DIMENSION = 355
VALUE_MIN = 1
VALUE_MAX = 355
ALPHA = 0.5
POSITIONAL_WEIGHTS = (0.6, 0.15, 0.125, 0.125)
CENTRES = [1 + i * 354 / 23 for i in range(24)]
LAGS = (1, 2, 3, 5, 8, 13, 21, 34)
SEQUENCE_LIMITS = {"autocorrelation": -0.23, "small_step_share": 0.05, "nearby_pair_share": 0.07}

_HERE = Path(__file__).resolve().parent
DATA_DIR = _HERE / "dubias_data"
_CACHE: dict | None = None


# ---------------------------------------------------------------- 解码 / 加载
def decode_detector(buf: bytes) -> dict:
    """shared_detector.bin：u32 LE 头长度 + JSON 头（$f32 引用）+ 按字节位分组的 float32。"""
    header_len = int.from_bytes(buf[0:4], "little")
    start = math.ceil((4 + header_len) / 4) * 4
    count = (len(buf) - start) // 4
    raw = bytearray(count * 4)
    for i in range(count):
        base = start + i
        for b in range(4):
            raw[i * 4 + b] = buf[base + b * count]
    floats = np.frombuffer(bytes(raw), dtype="<f4")
    header = json.loads(buf[4 : 4 + header_len].decode("utf-8"))

    def revive(o):
        if isinstance(o, dict):
            if "$f32" in o:
                off = int(o["$f32"])
                return floats[off : off + int(o["n"])].astype(np.float64).tolist()
            return {k: revive(v) for k, v in o.items()}
        if isinstance(o, list):
            return [revive(x) for x in o]
        return o

    return revive(header)


def load(data_dir: str | Path | None = None) -> dict:
    """返回 {"bank":..., "artifact":...}，进程内缓存。"""
    global _CACHE
    if _CACHE is not None:
        return _CACHE
    d = Path(data_dir) if data_dir else DATA_DIR
    bank = json.loads((d / "unified_bank.json").read_text(encoding="utf-8"))
    artifact = decode_detector((d / "shared_detector.bin").read_bytes())
    _CACHE = {"bank": bank, "artifact": artifact, "_prep": _prepare(artifact)}
    return _CACHE


def _prepare(a: dict) -> dict:
    r = a["ranker"]
    b = r["bank"]
    prep = {
        "model_ids": list(a["model_ids"]),
        "full_params": [(np.asarray(p["mean"], float), np.asarray(p["scale"], float)) for p in r["full_params"]],
        "head_params": [(np.asarray(p["mean"], float), np.asarray(p["scale"], float)) for p in r["head_params"]],
        "lda_w": np.asarray(r["lda_weights"], float),
        "lda_b": np.asarray(r["lda_bias"], float),
        "refs": [np.asarray(x, float) for x in r["references"]],
        "ref_all": np.vstack([np.asarray(x, float) for x in r["references"]]),
        "ref_slices": None,  # 见 _prepare 末尾
        "h": {
            "mean": np.asarray(b["hellinger"]["feature_mean"], float),
            "scale": np.asarray(b["hellinger"]["feature_scale"], float),
            "basis": np.asarray(b["hellinger"]["nuisance_basis"], float),
            "centroids": np.asarray(b["hellinger"]["centroids"], float),
        },
        "o": {
            "mean": np.asarray(b["ordered_blocks"]["feature_mean"], float),
            "scale": np.asarray(b["ordered_blocks"]["feature_scale"], float),
            "basis": np.asarray(b["ordered_blocks"]["nuisance_basis"], float),
            "centroids": np.asarray(b["ordered_blocks"]["centroids"], float),
            "env": [np.asarray(x, float) for x in b["ordered_blocks"]["environment_centroids"]],
        },
        "blend": (float(r["blend"]["frequency"]), float(r["blend"]["positional"])),
        "positional": {
            "params": [(np.asarray(p["mean"], float), np.asarray(p["scale"], float)) for p in r["positional"]["params"]],
            "w": np.asarray(r["positional"]["weights"], float),
            "b": np.asarray(r["positional"]["bias"], float),
        },
        "tau": float(a["calibration"]["tau"]) if a.get("calibration") else None,
    }
    _off, _sl = 0, []
    for _x in r["references"]:
        _n = len(_x)
        _sl.append((_off, _off + _n))
        _off += _n
    prep["ref_slices"] = _sl
    return prep


# ---------------------------------------------------------------- 基础特征
def parse_numbers(text: str) -> list[int]:
    """最长一段 1–355 整数；字母打断一段序列（同 fingerprint-core.js parseNumbers）。"""
    runs: list[list[int]] = []
    cur: list[int] = []
    prev_end = 0
    s = str(text)
    import re

    for m in re.finditer(r"\d+", s):
        sep = s[prev_end : m.start()]
        value = int(m.group(0))
        if cur and any(ch.isalpha() for ch in sep):
            runs.append(cur)
            cur = []
        if VALUE_MIN <= value <= VALUE_MAX:
            cur.append(value)
        prev_end = m.end()
    if cur:
        runs.append(cur)
    return max(runs, key=len) if runs else []


def requested_numbers(numbers: list[int], expected: int) -> list[int]:
    return numbers[:expected] if expected and expected > 0 else numbers


def count_numbers(numbers: list[int]) -> np.ndarray:
    counts = np.zeros(DIMENSION, float)
    for v in numbers:
        counts[v - VALUE_MIN] += 1.0
    return counts


def hellinger_feature(counts: np.ndarray) -> np.ndarray:
    total = counts.sum() + ALPHA * DIMENSION
    return np.sqrt((counts + ALPHA) / total)


def _split_into_four(values):
    n = len(values)
    base = n // 4
    out, i = [], 0
    for k in range(4):
        take = base + (1 if k < n - base * 4 else 0)
        out.append(values[i : i + take])
        i += take
    return out


def ordered_block_feature(numbers: list[int]) -> np.ndarray:
    pieces: list[float] = []
    for chunk in _split_into_four(numbers):
        bins = np.full(16, 0.5)
        for v in chunk:
            bins[min(15, int((v - 1) * 16 // 355))] += 1.0
        pieces.extend(np.sqrt(bins / bins.sum()).tolist())
    digits = np.full(10, 0.5)
    for v in numbers:
        digits[v % 10] += 1.0
    pieces.extend(np.sqrt(digits / digits.sum()).tolist())
    return np.asarray(pieces, float)


def position_kernel(numbers: list[int]) -> np.ndarray:
    """102 维 = 24 个数值 RBF × 3 个相对位置多项式 + 10 个末位指示 × 3。"""
    n = len(numbers)
    x = np.asarray(numbers, float)
    t = (np.arange(n) + 0.5) * 2 / n - 1
    basis = np.stack([t, 0.5 * (3 * t * t - 1), 0.5 * (5 * t**3 - 3 * t)], axis=1)  # n×3
    rbf = np.exp(-0.5 * ((x[:, None] - np.asarray(CENTRES)[None, :]) / 20) ** 2)      # n×24
    digit = np.eye(10)[x.astype(int) % 10]                                           # n×10
    feats = np.concatenate([rbf, digit], axis=1)                                     # n×34
    return (feats.T @ basis / n).ravel()


def _centred_transitions(symbols, bins: int) -> np.ndarray:
    s = np.asarray(symbols, int)
    joint = np.full((bins, bins), 0.5)
    if len(s) > 1:
        np.add.at(joint, (s[:-1], s[1:]), 1.0)
    joint /= (len(s) - 1 + 0.5 * bins * bins)
    return (joint - np.outer(joint.sum(axis=1), joint.sum(axis=0))).ravel()


def sequence_features(numbers: list[int]) -> np.ndarray:
    x = np.asarray(numbers, float)
    n = len(x)
    m = x.mean()
    sd = max(math.sqrt(((x - m) ** 2).mean()), 1.0)
    s = (x - m) / sd
    out: list[float] = []
    for lag in LAGS:
        cnt = n - lag
        d = x[lag:] - x[:cnt]
        out.append(float((s[lag:] * s[:cnt]).mean()))
        out.append(float(np.abs(d).mean()) / 355)
        out.append(float((d > 0).mean()))
        out.append(float((d == 0).mean()))
        out.append(float((np.abs(d) <= 5).mean()))
        out.append(float((np.abs(d) <= 20).mean()))
    buckets8 = [min(7, int((v - 1) * 8 // 355)) for v in numbers]
    out.extend(_centred_transitions(buckets8, 8).tolist())
    out.extend(_centred_transitions([v % 10 for v in numbers], 10).tolist())
    diff = x[1:] - x[:-1]
    zstep = np.abs(s[1:] - s[:-1])
    out.append(float((np.sign(diff[1:]) == np.sign(diff[:-1])).mean()))
    out.append(float((diff[1:] == diff[:-1]).mean()))
    out.append(float((x[:-1].astype(int) % 10 == x[1:].astype(int) % 10).mean()))
    out.append(float((zstep > 1).mean()))
    out.append(float((zstep > 2).mean()))
    buckets16 = np.array([min(15, int((v - 1) * 16 // 355)) for v in numbers])
    ind = (buckets16[:, None] == np.arange(16)[None, :]).astype(float)
    cs = np.vstack([np.zeros(16), np.cumsum(ind, axis=0)])
    for width in (4, 8, 16):
        win = cs[width:] - cs[:-width]                     # (n-width+1) × 16
        out.append(float((win > 0).sum(axis=1).mean() / width))
    return np.asarray(out, float)


def _unit(v: np.ndarray) -> np.ndarray:
    n = max(float(np.linalg.norm(v)), 1e-12)
    return v / n


def _z(v: np.ndarray) -> np.ndarray:
    s = max(float(v.std()), 1e-12)
    return (v - v.mean()) / s


def positional_features(numbers: list[int]) -> list[np.ndarray]:
    return [
        hellinger_feature(count_numbers(numbers)),
        ordered_block_feature(numbers),
        position_kernel(numbers),
        sequence_features(numbers),
    ]


def positional_decision(numbers: list[int], prep: dict) -> np.ndarray:
    pos = prep["positional"]
    parts = positional_features(numbers)
    chunks = []
    for j, block in enumerate(parts):
        mean, scale = pos["params"][j]
        chunks.append(_unit((block - mean) / scale) * math.sqrt(POSITIONAL_WEIGHTS[j]))
    x = np.concatenate(chunks)
    return pos["w"] @ x + pos["b"]


# ---------------------------------------------------------------- 排名器
def _transform(blocks: list[np.ndarray], params) -> np.ndarray:
    chunks = []
    for j, block in enumerate(blocks):
        mean, scale = params[j]
        chunks.append(_unit((block - mean) / scale) * math.sqrt(0.75 if j == 0 else 0.25))
    return np.concatenate(chunks)


def _subtract(v: np.ndarray, basis: np.ndarray) -> np.ndarray:
    coef = basis @ v
    return v - coef @ basis


def _baseline(blocks: list[np.ndarray], prep: dict) -> np.ndarray:
    h, o = prep["h"], prep["o"]
    hu = _unit(_subtract((blocks[0] - h["mean"]) / h["scale"], h["basis"]))
    marginal = h["centroids"] @ hu
    o_centered = (blocks[1] - o["mean"]) / o["scale"]
    raw = _unit(o_centered)
    projected = _unit(_subtract(o_centered, o["basis"]))
    templates = np.stack([(env @ raw) for env in o["env"]]).max(axis=0)
    nuisance = o["centroids"] @ projected
    ordered = _z(0.5 * _z(templates) + 0.5 * _z(nuisance))
    return 0.5 * _z(marginal) + 0.5 * ordered


def _answer_features(numbers: list[int]) -> dict:
    """一条回答的全部四块特征 + 前 128 个整数的两块特征（LDA 用）。"""
    h = hellinger_feature(count_numbers(numbers))
    o = ordered_block_feature(numbers)
    head = numbers[:128]
    return {
        "h": h,
        "o": o,
        "h128": hellinger_feature(count_numbers(head)),
        "o128": ordered_block_feature(head),
        "kernel": position_kernel(numbers),
        "seq": sequence_features(numbers),
    }


def _positional_from(f: dict, prep: dict) -> np.ndarray:
    pos = prep["positional"]
    parts = (f["h"], f["o"], f["kernel"], f["seq"])
    chunks = []
    for j, block in enumerate(parts):
        mean, scale = pos["params"][j]
        chunks.append(_unit((block - mean) / scale) * math.sqrt(POSITIONAL_WEIGHTS[j]))
    return pos["w"] @ np.concatenate(chunks) + pos["b"]


def rank(numbers_list: list[list[int]], prep: dict) -> np.ndarray:
    """上游 rankSharedNumbers：frequency(LDA/kNN/centroid) 与 positional 各半。

    向量化版：kNN 那一支把 82 个模型的参考回答拼成一个大矩阵，一次矩阵乘法算全部平方距离，
    再按模型切片取最近 7 个。数值口径与逐条 _nearest 完全一致（见 530 条金标准校验）。
    """
    feats = [_answer_features(n) for n in numbers_list]
    ax = np.stack([
        np.concatenate([
            _unit((f["h"] - prep["full_params"][0][0]) / prep["full_params"][0][1]) * math.sqrt(0.75),
            _unit((f["o"] - prep["full_params"][1][0]) / prep["full_params"][1][1]) * math.sqrt(0.25),
        ])
        for f in feats
    ])
    lda = np.stack([
        _z(prep["lda_w"] @ np.concatenate([
            _unit((f["h128"] - prep["head_params"][0][0]) / prep["head_params"][0][1]) * math.sqrt(0.75),
            _unit((f["o128"] - prep["head_params"][1][0]) / prep["head_params"][1][1]) * math.sqrt(0.25),
        ]) + prep["lda_b"])
        for f in feats
    ])
    l = _z(lda.mean(axis=0))
    # ---- kNN 支：全局参考矩阵一次算完
    R, slices = prep["ref_all"], prep["ref_slices"]
    rn = (R * R).sum(axis=1)
    dist = np.zeros((len(ax), len(slices)))
    for i, f_x in enumerate(ax):
        d = np.maximum(0.0, float(f_x @ f_x) + rn - 2.0 * (R @ f_x))
        dist[i] = [np.sort(d[a:b])[:7].mean() for a, b in slices]
    near = _z(-np.median(dist, axis=0))
    base = _z(np.stack([_baseline([f["h"], f["o"]], prep) for f in feats]).mean(axis=0))
    frequency = _z(0.5 * l + 0.25 * near + 0.25 * base)
    positional = _z(np.stack([_z(_positional_from(f, prep)) for f in feats]).mean(axis=0))
    bf, bp = prep["blend"]
    return bf * frequency + bp * positional


def calibrate(ranking: np.ndarray, prep: dict) -> np.ndarray | None:
    tau = prep.get("tau")
    if not tau:
        return None
    logits = tau * ranking
    w = np.exp(logits - logits.max())
    return w / w.sum()


# ---------------------------------------------------------------- 形态闸
def _nearby_pair_share(x: np.ndarray) -> float:
    close = pairs = 0
    for lag in (1, 2, 3):
        d = np.abs(x[lag:] - x[:-lag])
        close += int((d <= 20).sum())
        pairs += len(d)
    return close / pairs if pairs else 1.0


def sequence_shape(nums: list[list[int]]) -> dict:
    autocorr, small = [], []
    for n in nums:
        x = np.asarray(n, float)
        m = x.mean()
        var = ((x - m) ** 2).mean()
        steps = x[1:] - x[:-1]
        autocorr.append(float(((x[1:] - m) * (x[:-1] - m)).mean() / var) if var else 1.0)
        small.append(float((np.abs(steps) <= 20).mean()))
    ac = float(np.median(autocorr))
    ss = float(np.median(small))
    np_share = float(np.median([_nearby_pair_share(np.asarray(n, float)) for n in nums]))
    model_like = ac <= SEQUENCE_LIMITS["autocorrelation"] or ss <= SEQUENCE_LIMITS["small_step_share"] or np_share <= SEQUENCE_LIMITS["nearby_pair_share"]
    return {"autocorrelation": ac, "small_step_share": ss, "nearby_pair_share": np_share, "model_like": model_like}


# ---------------------------------------------------------------- 对外入口
def analyze(outputs: list[dict], data: dict | None = None, allow_partial: bool = False) -> dict:
    """对齐 analyzeSharedOutputs：outputs = [{"text":..., "expected_count":N}, ...]"""
    data = data or load()
    prep = data["_prep"]
    bank = data["bank"]
    model_ids = prep["model_ids"]

    parsed = [parse_numbers(o.get("text", "")) for o in outputs]
    diagnostics = []
    accepted_idx = []
    for i, (o, nums) in enumerate(zip(outputs, parsed)):
        expected = int(o.get("expected_count") or 0)
        minimum = max(80, math.ceil(expected * 0.55))
        ok = len(nums) >= minimum
        diagnostics.append({"index": i, "parsed_numbers": len(nums), "minimum_numbers": minimum, "accepted": ok})
        if ok:
            accepted_idx.append(i)
    scored = [requested_numbers(parsed[i], int(outputs[i].get("expected_count") or 0)) for i in range(len(outputs))]
    accepted = [scored[i] for i in accepted_idx]
    used = len(accepted)
    counts_tot = None
    for _seq in accepted:
        _c = count_numbers(_seq)
        counts_tot = _c if counts_tot is None else counts_tot + _c
    common = {"used_outputs": used, "diagnostics": diagnostics, "probability": None,
              "counts": None if counts_tot is None else [int(x) for x in counts_tot]}
    if not used:
        return {**common, "decision": "unscorable", "prediction": "", "results": []}
    shape = sequence_shape(accepted)
    common["sequence"] = shape
    if not shape["model_like"]:
        return {**common, "decision": "not_model", "prediction": "", "prediction_name": "不像语言模型回答", "results": []}
    if used < 3 and not allow_partial:
        return {**common, "decision": "unscorable", "prediction": "", "results": []}
    ranking = rank(accepted, prep)
    probs = calibrate(ranking, prep) if used == 3 else None
    order = np.argsort(-ranking)
    results = [
        {
            "model": model_ids[int(i)],
            "score": float(ranking[int(i)]),
            "probability": None if probs is None else float(probs[int(i)]),
        }
        for i in order
    ]
    top = results[0]
    return {
        **common,
        "decision": "partial" if used < 3 else "scored",
        "prediction": top["model"],
        "probability": top["probability"],
        "ranking_score": top["score"],
        "results": results,
    }


def bank_ids(data: dict | None = None) -> list[str]:
    data = data or load()
    return list(data["bank"]["models"][i]["id"] for i in range(len(data["bank"]["models"])))

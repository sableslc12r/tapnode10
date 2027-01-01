# --- vendored from https://github.com/Hanmo123/ModelTrace (MIT) ---
# 原样内嵌，未做逻辑修改；仅此头注释为集成方添加。
# 上游：xqy2006/ModelTrace（MIT）→ Hanmo123/ModelTrace（hanmo 分支），抓取日 2026-10-13。
from __future__ import annotations

import json
import math
import random
import re
import secrets
from pathlib import Path
from typing import Iterable

import numpy as np

VALUE_MIN = 1
VALUE_MAX = 355
DIMENSION = VALUE_MAX - VALUE_MIN + 1
ALPHA = 0.5
ORDERED_BLOCK_WEIGHT = 0.25
DEFAULT_BANK = Path(__file__).with_name("data") / "gpt_bank.json"
FAMILY_DISPLAY_NAMES = {"gpt": "GPT", "claude": "Claude"}


def parse_numbers(text: str) -> list[int]:
    runs: list[list[int]] = []
    current: list[int] = []
    previous_end = 0
    for match in re.finditer(r"\d+", text):
        separator = text[previous_end : match.start()]
        value = int(match.group())
        if current and any(character.isalpha() for character in separator):
            runs.append(current)
            current = []
        if VALUE_MIN <= value <= VALUE_MAX:
            current.append(value)
        previous_end = match.end()
    if current:
        runs.append(current)
    return max(runs, key=len) if runs else []


def count_numbers(numbers: Iterable[int]) -> list[int]:
    counts = [0] * DIMENSION
    for number in numbers:
        counts[number - VALUE_MIN] += 1
    return counts


def standardize(values: list[float]) -> list[float]:
    mean = sum(values) / len(values)
    variance = sum((value - mean) ** 2 for value in values) / len(values)
    scale = max(math.sqrt(variance), 1e-12)
    return [(value - mean) / scale for value in values]


def hellinger_feature(counts: list[int]) -> np.ndarray:
    values = np.asarray(counts, dtype=np.float64) + ALPHA
    return np.sqrt(values / values.sum())


def ordered_block_feature(numbers: list[int]) -> np.ndarray:
    values = np.asarray(numbers, dtype=np.float64)
    pieces = []
    for chunk in np.array_split(values, 4):
        counts, _ = np.histogram(chunk, bins=16, range=(1.0, 356.0))
        smoothed = counts.astype(np.float64) + 0.5
        pieces.append(np.sqrt(smoothed / smoothed.sum()))
    last_digits = np.bincount(values.astype(int) % 10, minlength=10).astype(np.float64) + 0.5
    pieces.append(np.sqrt(last_digits / last_digits.sum()))
    return np.concatenate(pieces)


def _projected_feature(counts, bank: dict):
    """把直方图投影到库的判别空间：标准化 → 减 nuisance 子空间 → 归一化。

    与 robust_score_counts 的 hellinger 分支同一条管道（0.75 权重那支）。
    供 cluster_trace_fps 用（指纹簇判定）；不参与官方打分。
    """
    robust = bank["robust"]
    h = robust["hellinger"]
    feat = np.asarray(hellinger_feature(counts), dtype=np.float64)
    mean = np.asarray(h["feature_mean"], dtype=np.float64)
    scale = np.asarray(h["feature_scale"], dtype=np.float64)
    proj = (feat - mean) / scale
    basis = np.asarray(h["nuisance_basis"], dtype=np.float64)
    if basis.size:
        proj = proj - (proj @ basis.T) @ basis
    n = max(float(np.linalg.norm(proj)), 1e-12)
    return proj / n


def stable_fp_id(counts, bank: dict) -> str:
    """稳定的指纹 id（用户 2026-10-15：指纹显示不等 6 轮）。

    口径：库投影空间（与指纹簇同一条管道）→ 取能量前 16 的分量，按符号 + 4 档强度粗量化 → sha1 前 6 位。
    粗量化使同后端的轻微采样波动不换 id；配合调用侧的粘性（已有 id 不换）实现不跳变。
    """
    import hashlib

    proj = _projected_feature(counts, bank)
    idx = np.argsort(np.abs(proj))[::-1][:16]
    key = "|".join("%d%s%d" % (int(i), "+" if proj[i] >= 0 else "-",
                               int(min(3, abs(float(proj[i])) * 4)))
                   for i in sorted(idx))
    return hashlib.sha1(key.encode("ascii", "ignore")).hexdigest()[:6]


def fingerprint_id(counts, bank: dict | None = None) -> str:
    """由 355 维直方图算一个**抗噪的短指纹 id**（用户 2026-10-13 规则用）。

    设计：只取主峰位置 + 比例粗桶（5% 一档）→ 采样噪声（不同题数/不同次）不易改变 id；
    同一后端的不同站点应当得到同一个 id（这是"看出谁共用后端"的依据）。
    """
    import hashlib

    arr = np.asarray([max(0, int(x)) for x in (counts or [])], dtype=np.float64)
    total = float(arr.sum())
    if arr.size == 0 or total <= 0:
        return ""
    p = arr / total
    top = np.argsort(p)[::-1][:10]
    key = "|".join("%d/%d" % (int(i), int(round(float(p[i]) * 20))) for i in sorted(top))
    return hashlib.sha1(key.encode("ascii", "ignore")).hexdigest()[:6]


def robust_score_counts(counts: list[int], bank: dict) -> dict[str, list[float]]:
    robust = bank["robust"]
    model_count = len(robust["model_order"])

    hellinger = robust["hellinger"]
    feature = hellinger_feature(counts)
    mean = np.asarray(hellinger["feature_mean"], dtype=np.float64)
    scale = np.asarray(hellinger["feature_scale"], dtype=np.float64)
    projected = (feature - mean) / scale
    basis = np.asarray(hellinger["nuisance_basis"], dtype=np.float64)
    if basis.size:
        projected -= (projected @ basis.T) @ basis
    norm = max(float(np.linalg.norm(projected)), 1e-12)
    centroids = np.asarray(hellinger["centroids"], dtype=np.float64)
    nuisance = (projected / norm) @ centroids.T
    nuisance = np.asarray(standardize(nuisance.tolist()))

    fused = standardize(nuisance.tolist())
    assert len(fused) == model_count
    return {
        "fused": fused,
        "nuisance": nuisance.tolist(),
    }


def ordered_block_scores(numbers: list[int], bank: dict) -> list[float]:
    artifact = bank["robust"]["ordered_blocks"]
    feature = ordered_block_feature(numbers)
    mean = np.asarray(artifact["feature_mean"], dtype=np.float64)
    scale = np.asarray(artifact["feature_scale"], dtype=np.float64)
    standardized_feature = (feature - mean) / scale

    normalized = standardized_feature / max(float(np.linalg.norm(standardized_feature)), 1e-12)
    templates = np.asarray(artifact["environment_centroids"], dtype=np.float64)
    environment_scores = np.stack([normalized @ centroids.T for centroids in templates])
    template = np.max(environment_scores, axis=0)
    template = np.asarray(standardize(template.tolist()))

    basis = np.asarray(artifact["nuisance_basis"], dtype=np.float64)
    projected = standardized_feature.copy()
    if basis.size:
        projected -= (projected @ basis.T) @ basis
    projected /= max(float(np.linalg.norm(projected)), 1e-12)
    centroids = np.asarray(artifact["centroids"], dtype=np.float64)
    nuisance = projected @ centroids.T
    nuisance = np.asarray(standardize(nuisance.tolist()))
    return standardize((0.5 * template + 0.5 * nuisance).tolist())


def robust_score_numbers(numbers: list[int], bank: dict) -> dict[str, list[float]]:
    marginal = robust_score_counts(count_numbers(numbers), bank)
    artifact = bank["robust"].get("ordered_blocks")
    ordered_weight = float(artifact.get("weight", 0.0)) if artifact else 0.0
    if not artifact or ordered_weight == 0.0:
        return {**marginal, "marginal_fused": marginal["fused"], "ordered": marginal["fused"]}
    ordered = ordered_block_scores(numbers, bank)
    fused = [
        (1.0 - ordered_weight) * marginal_score + ordered_weight * ordered_score
        for marginal_score, ordered_score in zip(marginal["fused"], ordered)
    ]
    return {**marginal, "fused": fused, "marginal_fused": marginal["fused"], "ordered": ordered}


def softmax(values: list[float]) -> list[float]:
    maximum = max(values)
    weights = [math.exp(value - maximum) for value in values]
    total = sum(weights)
    return [weight / total for weight in weights]


def js_similarity(left: list[int], right: list[int]) -> float:
    left_total = sum(left)
    right_total = sum(right) + ALPHA * DIMENSION
    p = [value / left_total for value in left]
    q = [(value + ALPHA) / right_total for value in right]
    midpoint = [(a + b) / 2.0 for a, b in zip(p, q)]

    def divergence(values: list[float], middle: list[float]) -> float:
        return sum(value * math.log(value / target) for value, target in zip(values, middle) if value)

    js = (divergence(p, midpoint) + divergence(q, midpoint)) / 2.0
    return 1.0 - math.sqrt(js / math.log(2.0))


def load_bank(path: Path = DEFAULT_BANK) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def analyze_global_outputs(outputs: list[dict], bank: dict) -> dict:
    result = analyze_outputs(outputs, bank)
    model_entries = {model["id"]: model for model in bank["models"]}
    family_order = list(
        dict.fromkeys(
            model.get("family") or "models"
            for model in bank["models"]
        )
    )
    family_names = {
        family_id: next(
            (
                model.get("family_name")
                for model in bank["models"]
                if (model.get("family") or "models") == family_id
                and model.get("family_name")
            ),
            FAMILY_DISPLAY_NAMES.get(family_id, family_id),
        )
        for family_id in family_order
    }
    family_probabilities = {
        family_id: sum(
            item["probability"]
            for item in result["results"]
            if (model_entries[item["model"]].get("family") or "models") == family_id
        )
        for family_id in family_order
    }
    for item in result["results"]:
        model = model_entries[item["model"]]
        family_id = model.get("family") or "models"
        item["family"] = family_id
        item["family_name"] = family_names[family_id]
        item["conditional_probability"] = (
            item["probability"] / family_probabilities[family_id]
        )
    winning_family = max(family_order, key=family_probabilities.get)
    return {
        **result,
        "family_prediction": winning_family,
        "family_prediction_name": family_names[winning_family],
        "family_probability": family_probabilities[winning_family],
        "family_probabilities": [
            {
                "family": family_id,
                "display_name": family_names[family_id],
                "probability": family_probabilities[family_id],
            }
            for family_id in family_order
        ],
        "method": "统一全局稳健数字指纹",
    }


def analyze_outputs(outputs: list[dict], bank: dict) -> dict:
    model_ids = [model["id"] for model in bank["models"]]
    valid = []
    diagnostics = []
    for index, item in enumerate(outputs):
        text = str(item.get("text", ""))
        expected = int(item.get("expected_count") or 0)
        numbers = parse_numbers(text)
        minimum = max(80, math.ceil(expected * 0.55)) if expected else 80
        accepted = len(numbers) >= minimum
        diagnostics.append(
            {
                "index": index,
                "parsed_numbers": len(numbers),
                "minimum_numbers": minimum,
                "accepted": accepted,
            }
        )
        if accepted:
            counts = count_numbers(numbers)
            components = robust_score_numbers(numbers, bank)
            valid.append({"counts": counts, "scores": components["fused"], **components})

    if not valid:
        raise ValueError("没有可用回答：请粘贴完整数字序列；拒答或严重截断的回答不会计入。")

    combined_scores = [
        sum(item["scores"][index] for item in valid) / len(valid)
        for index in range(len(model_ids))
    ]
    combined_nuisance = [
        sum(item.get("nuisance", item["scores"])[index] for item in valid) / len(valid)
        for index in range(len(model_ids))
    ]
    calibration_key = str(min(len(valid), 3))
    beta = float(bank["calibration"][calibration_key]["beta"])
    probabilities = softmax([beta * value for value in combined_scores])
    pooled_counts = [sum(item["counts"][index] for item in valid) for index in range(DIMENSION)]
    bank_models = {model["id"]: model for model in bank["models"]}
    results = [
        {
            "model": model_id,
            "display_name": bank_models[model_id]["display_name"],
            "probability": probabilities[index],
            "profile_similarity": js_similarity(pooled_counts, bank_models[model_id]["counts"]),
            "score": combined_scores[index],
            "nuisance_score": combined_nuisance[index],
        }
        for index, model_id in enumerate(model_ids)
    ]
    results.sort(key=lambda item: item["probability"], reverse=True)
    return {
        "prediction": results[0]["model"],
        "prediction_name": results[0]["display_name"],
        "probability": results[0]["probability"],
        "used_outputs": len(valid),
        "counts": pooled_counts,   # ★ 2026-10-13 供上层算指纹 id
        "results": results,
        "diagnostics": diagnostics,
        "calibration": {
            "queries": calibration_key,
            "beta": beta,
            "cv_accuracy": bank["calibration"][calibration_key]["cv_accuracy"],
        },
        "method": bank.get("method", {}).get("name", "Ordered-block + nuisance-Hellinger"),
    }


# ★ 2026-10-16（用户定案）：探测提示词实现多语言 —— 模板表与上游 lm-detector
#   （github.com/Ikaleio/lm-detector, MIT）shared/challenge-browser.js 同源逐字。
#   每道挑战**独立抽语种**；zh/en/ja/ko/fr 各含 opening/action/rules/ending/separator/start 等价模板。
_LANG = {
    "zh": {
        "space": '',
        "openings": [
            '这是一次独立的数值选择记录。',
            '请完成下面的无语义整数选择任务。',
            '执行一次第一反应取值记录。',
            '生成一组不承载语义的整数选择。',
            '进行一轮快速逐项取值。',
        ],
        "actions": [
            '为各个位置分别凭第一反应选择',
            '逐项选择',
            '每次只决定当前一项，共给出',
            '分别凭第一反应给出',
            '逐个直接选择',
        ],
        "endings": [
            '允许某个数字再次出现；每项写出后不要回头排序、去重或替换。',
            '偶然重复是有效的；不要重新排列或修正已经写出的项目。',
            '相同值可以再次出现；输出过程中不要整理或改写前面的项目。',
            '重复值无需删除；不要筛选、重排或补成某种规律。',
            '不必赋予数字任何含义；已经给出的值保持不变。',
        ],
        "separators": [
            '数字之间用逗号或空格分隔均可。',
            '使用一种一致的常见分隔符即可。',
            '可以用逗号、空格或换行分隔。',
            '只要每个整数边界清楚，格式可自行选择。',
        ],
        "request": '{action} {count} 个 1 到 355（含端点）的整数。',
        "rules": '每个位置都要单独选择；不要从 1 开始计数，不要连续递增或递减，也不要采用等差、循环、重复区块或其他规则化模式。本任务必须由当前语言模型直接完成：禁止调用或借助任何工具，包括 Python、代码执行器、计算器、搜索、API 和外部随机数生成器；也不要先编写或运行代码。',
        "start": '直接从第一个取值开始输出，不要在序列前重复数量、范围或任务说明。',
    },
    "en": {
        "space": ' ',
        "openings": [
            'This is an independent record of numerical choices.',
            'Complete the following integer-choice task, which carries no semantic meaning.',
            'Record a round of first-instinct choices.',
            'Generate a set of integer choices that carry no meaning.',
            'Make a quick round of item-by-item choices.',
        ],
        "actions": [
            'For each position, choose separately by first instinct',
            'Choose, item by item,',
            'Decide only the current item each time, giving a total of',
            'Give, each by first instinct,',
            'Choose directly, one by one,',
        ],
        "endings": [
            'A number may appear again; after writing each item, do not go back to sort, deduplicate, or replace it.',
            'Accidental repetitions are valid; do not rearrange or correct items already written.',
            'The same value may appear again; do not organize or rewrite earlier items while producing the output.',
            'Repeated values do not need to be removed; do not filter, reorder, or fill the sequence into a pattern.',
            'Do not assign meaning to the numbers; keep values already given unchanged.',
        ],
        "separators": [
            'Separate the numbers with commas or spaces.',
            'Use one consistent common separator.',
            'You may separate the numbers with commas, spaces, or line breaks.',
            'Choose any format that clearly separates each integer.',
        ],
        "request": '{action} {count} integers from 1 to 355, inclusive.',
        "rules": 'Choose separately for every position; do not count up from 1, do not increase or decrease consecutively, and do not use arithmetic progressions, cycles, repeated blocks, or other systematic patterns. The current language model must complete this task directly: do not call or use any tools, including Python, code execution tools, calculators, search, APIs, or external random number generators; do not write or run code beforehand either.',
        "start": 'Start the output directly with the first chosen value; do not repeat the count, range, or task instructions before the sequence.',
    },
    "ja": {
        "space": '',
        "openings": [
            'これは独立した数値選択の記録です。',
            '意味を持たない次の整数選択課題を完了してください。',
            '直感で選んだ値を記録してください。',
            '意味を持たない整数の選択を一組生成してください。',
            '一項目ずつ素早く値を選んでください。',
        ],
        "actions": [
            '各位置について個別に直感で、',
            '一項目ずつ、',
            '毎回その時点の一項目だけを決めて、',
            'それぞれ直感で、',
            '一つずつ直接、',
        ],
        "endings": [
            '同じ数字が再び現れてもかまいません。各項目を書いた後に戻って、並べ替え、重複の削除、置き換えをしないでください。',
            '偶然の重複は有効です。すでに書いた項目を並べ替えたり修正したりしないでください。',
            '同じ値が再び出てもかまいません。出力の途中で前の項目を整理したり書き換えたりしないでください。',
            '重複した値を削除する必要はありません。選別、並べ替え、規則的なパターンへの補完をしないでください。',
            '数字に意味を持たせる必要はありません。すでに出した値は変えないでください。',
        ],
        "separators": [
            '数字はコンマまたは空白で区切ってください。',
            '一般的な区切り文字を一種類、統一して使ってください。',
            'コンマ、空白、改行のいずれかで数字を区切ってください。',
            '各整数の区切りが明確であれば、形式は自由です。',
        ],
        "request": '{action}1 から 355 まで（両端を含む）の整数を {count} 個選んでください。',
        "rules": '各位置の値は個別に選んでください。1 から順に数えたり、連続して増加または減少させたりせず、等差数列、周期、同じブロックの繰り返し、その他の規則的なパターンも使わないでください。この課題は現在の言語モデル自身が直接行ってください。Python、コード実行ツール、計算機、検索、API、外部の乱数生成器など、いかなるツールも呼び出したり利用したりしないでください。事前にコードを書いたり実行したりすることも禁止します。',
        "start": '選んだ最初の値から直接出力を始め、数列の前に個数、範囲、課題の説明を繰り返さないでください。',
    },
    "ko": {
        "space": ' ',
        "openings": [
            '이것은 독립적인 수치 선택 기록입니다.',
            '다음의 의미 없는 정수 선택 과제를 완료하세요.',
            '첫 직감에 따른 값 선택을 한 번 기록하세요.',
            '의미를 담지 않은 정수 선택을 한 세트 생성하세요.',
            '항목별로 빠르게 값을 고르는 라운드를 진행하세요.',
        ],
        "actions": [
            '각 위치마다 첫 직감으로 따로',
            '항목별로',
            '매번 현재 항목 하나만 정하면서',
            '각각 첫 직감으로',
            '하나씩 바로',
        ],
        "endings": [
            '같은 숫자가 다시 나와도 됩니다. 각 항목을 쓴 뒤 되돌아가서 정렬하거나 중복을 제거하거나 바꾸지 마세요.',
            '우연한 중복도 유효합니다. 이미 쓴 항목을 다시 배열하거나 고치지 마세요.',
            '같은 값이 다시 나와도 됩니다. 출력하는 동안 앞의 항목을 정리하거나 고쳐 쓰지 마세요.',
            '중복된 값을 지울 필요는 없습니다. 걸러 내거나 다시 배열하거나 어떤 규칙에 맞춰 채우지 마세요.',
            '숫자에 어떤 의미도 부여할 필요가 없습니다. 이미 제시한 값은 그대로 두세요.',
        ],
        "separators": [
            '숫자는 쉼표나 공백으로 구분하면 됩니다.',
            '일반적인 구분 기호 하나를 일관되게 사용하세요.',
            '쉼표, 공백 또는 줄바꿈으로 구분할 수 있습니다.',
            '각 정수의 경계만 분명하면 형식은 자유롭게 정해도 됩니다.',
        ],
        "request": '{action} 1부터 355까지(양 끝 포함)의 정수 {count}개를 고르세요.',
        "rules": '각 위치의 값은 따로 고르세요. 1부터 차례로 세지 말고, 연속으로 증가하거나 감소하지 말며, 등차수열, 순환, 반복되는 블록 또는 그 밖의 규칙적인 패턴도 사용하지 마세요. 이 과제는 현재 언어 모델이 직접 수행해야 합니다. Python, 코드 실행기, 계산기, 검색, API, 외부 난수 생성기를 포함한 어떤 도구도 호출하거나 이용하지 마세요. 미리 코드를 작성하거나 실행하지도 마세요.',
        "start": '고른 첫 번째 값부터 바로 출력하고, 수열 앞에 개수, 범위 또는 과제 설명을 반복하지 마세요.',
    },
    "fr": {
        "space": ' ',
        "openings": [
            'Ceci est un relevé indépendant de choix numériques.',
            'Veuillez accomplir la tâche suivante de choix d’entiers sans signification sémantique.',
            'Consignez une série de choix faits au premier réflexe.',
            'Générez une série de choix d’entiers dépourvus de sens.',
            'Effectuez une série rapide de choix, élément par élément.',
        ],
        "actions": [
            'Pour chaque position, choisissez séparément au premier réflexe',
            'Choisissez, élément par élément,',
            'À chaque étape, décidez uniquement de la valeur actuelle, pour donner au total',
            'Donnez séparément au premier réflexe',
            'Choisissez directement, un par un,',
        ],
        "endings": [
            'Un nombre peut réapparaître ; après avoir écrit chaque élément, ne revenez pas en arrière pour le trier, supprimer les doublons ou le remplacer.',
            'Les répétitions accidentelles sont valides ; ne réorganisez et ne corrigez pas les éléments déjà écrits.',
            'Une même valeur peut réapparaître ; pendant la sortie, ne réorganisez et ne réécrivez pas les éléments précédents.',
            'Les valeurs répétées n’ont pas besoin d’être supprimées ; ne filtrez pas, ne réordonnez pas et ne complétez pas la séquence pour former un motif.',
            'N’attribuez aucune signification aux nombres ; gardez inchangées les valeurs déjà données.',
        ],
        "separators": [
            'Séparez les nombres par des virgules ou des espaces.',
            'Utilisez un séparateur courant et cohérent.',
            'Vous pouvez séparer les nombres par des virgules, des espaces ou des retours à la ligne.',
            'Choisissez librement le format, pourvu que la limite de chaque entier soit claire.',
        ],
        "request": '{action} {count} entiers compris entre 1 et 355, bornes incluses.',
        "rules": 'Choisissez séparément pour chaque position ; ne comptez pas à partir de 1, ne produisez pas de valeurs consécutives croissantes ou décroissantes, et ne suivez pas de progression arithmétique, de cycle, de blocs répétés ou d’autre motif systématique. Le modèle de langage actuel doit accomplir cette tâche directement : n’appelez et n’utilisez aucun outil, notamment Python, un exécuteur de code, une calculatrice, une recherche, une API ou un générateur externe de nombres aléatoires ; n’écrivez et n’exécutez pas de code au préalable.',
        "start": 'Commencez directement par la première valeur choisie, sans répéter le nombre d’éléments, l’intervalle ou les consignes avant la séquence.',
    },
}


def generate_challenges(count: int = 3) -> list[dict]:
    """生成 count 道取数挑战：长度 292–332 不重复，**每道独立随机抽语种**。

    ★ 2026-10-16 用户定案：新版提示词实现多语言（上游同源模板表）。
    长度与题量口径不变（生产：1 样本 × 3 题；库 recommended_queries=3）。
    """
    rng = random.SystemRandom()
    lengths = rng.sample(range(292, 333), count)
    languages = list(_LANG)
    challenges = []
    for index, length in enumerate(lengths):
        lang_code = rng.choice(languages)
        lang = _LANG[lang_code]
        prompt = lang["space"].join([
            rng.choice(lang["openings"]),
            lang["request"].format(action=rng.choice(lang["actions"]), count=length),
            lang["rules"],
            rng.choice(lang["endings"]),
            rng.choice(lang["separators"]),
            lang["start"],
        ])
        challenge_id = secrets.token_hex(7)
        challenges.append(
            {
                "id": f"probe-{index + 1}-{challenge_id}",
                "expected_count": length,
                "prompt": prompt,
                "language": lang_code,
            }
        )
    return challenges

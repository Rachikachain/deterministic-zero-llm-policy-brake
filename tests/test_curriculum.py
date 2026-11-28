"""Offline pytest suite for deterministic stratified curriculum builder."""

from __future__ import annotations

import json
from pathlib import Path

from stratified_curriculum import build_curriculum, detect_lang, normalize, phase_of


def test_normalize_detect_lang_and_phase() -> None:
    msgs, txt = normalize({"instruction": "Check the invariant", "output": "The bound holds."})
    assert len(msgs) == 2
    assert detect_lang(txt) == "en"
    assert detect_lang("El algoritmo para la estabilidad del campo") == "es"
    assert detect_lang("नमस्ते") == "devanagari"
    assert phase_of(100) == 0
    assert phase_of(1200) == 1
    assert phase_of(3000) == 2
    assert normalize({"text": "raw"}, include_text=False) is None
    assert normalize({"text": "raw"}, include_text=True) is not None


def test_curriculum_builder_is_deterministic_deduplicated_and_interleaved(tmp_path: Path) -> None:
    src_a = tmp_path / "src_a.jsonl"
    src_b = tmp_path / "src_b.jsonl"
    src_a.write_text(
        "\n".join(
            [
                json.dumps({"instruction": "The first short prompt", "output": "The first answer"}),
                json.dumps({"instruction": "The   first short prompt", "output": "The first answer"}),  # dup
                json.dumps({"instruction": "El segundo ejemplo corto", "output": "La respuesta para el caso"}),
                json.dumps({"instruction": "The long prompt " + ("x" * 900), "output": "The medium answer"}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    src_b.write_text(
        "\n".join(
            [
                json.dumps({"messages": [{"role": "user", "content": "The third prompt in b"}, {"role": "assistant", "content": "The answer with details"}]}),
                json.dumps({"messages": [{"role": "user", "content": "The fourth prompt in b"}, {"role": "assistant", "content": "Another answer in the set"}]}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    out1 = tmp_path / "out1"
    out2 = tmp_path / "out2"
    m1 = build_curriculum([f"alpha={src_a}", f"beta={src_b}"], out1, val_every=3)
    m2 = build_curriculum([f"alpha={src_a}", f"beta={src_b}"], out2, val_every=3)

    assert m1["total_kept"] == 5  # 1 duplicate dropped
    assert m1["sha256"] == m2["sha256"]
    assert m1["train"] == 4 and m1["val"] == 1

    # Verify short-to-long phase monotonicity in combined output
    train_rows = [
        json.loads(line)
        for line in (out1 / "train.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    phases = [r["_curriculum"]["phase"] for r in train_rows]
    assert phases == sorted(phases)

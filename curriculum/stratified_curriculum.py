#!/usr/bin/env python3
"""Deterministic stratified curriculum builder (stdlib-only).

Normalizes heterogeneous JSONL sources to `{"messages": [...]}`, deduplicates
via normalized SHA-256 content hashes, detects language/script strata, assigns
short-to-long complexity phases, and interleaves `(source, language)` strata
round-robin inside each phase for reproducible train/val splits and SHA-256
manifest verification.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

DEVANAGARI_RE = re.compile(r"[\u0900-\u097F]")
ES_STOP_RE = re.compile(r"\b(el|la|los|las|que|una|para|como|del|con)\b", re.I)
EN_STOP_RE = re.compile(r"\b(the|and|is|of|to|in|that|it|with)\b", re.I)


def load_jsonl(path: Path) -> Iterator[Dict[str, Any]]:
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict):
                yield row


def normalize(
    row: Dict[str, Any], include_text: bool = False
) -> Optional[Tuple[List[Dict[str, str]], str]]:
    """Normalize supported chat/instruction schemas into `(messages, plain_text)`."""
    if isinstance(row.get("messages"), list) and row["messages"]:
        msgs = [
            {"role": str(m.get("role", "user")), "content": str(m.get("content", ""))}
            for m in row["messages"]
            if isinstance(m, dict)
        ]
        if msgs:
            return msgs, "\n".join(m["content"] for m in msgs)
    system = str(row.get("system", "") or "")
    user = str(row.get("input") or row.get("instruction") or row.get("prompt") or "")
    ans = str(row.get("output") or row.get("response") or row.get("assistant") or "")
    if user and ans:
        msgs = []
        if system:
            msgs.append({"role": "system", "content": system})
        msgs.append({"role": "user", "content": user})
        msgs.append({"role": "assistant", "content": ans})
        return msgs, "\n".join([system, user, ans])
    if include_text and row.get("text"):
        text = str(row["text"])
        return [{"role": "user", "content": text}], text
    return None


def detect_lang(text: str) -> str:
    """Classify text into coarse script/language strata."""
    if DEVANAGARI_RE.search(text):
        return "devanagari"
    es = len(ES_STOP_RE.findall(text))
    en = len(EN_STOP_RE.findall(text))
    if es > en:
        return "es"
    if en > 0:
        return "en"
    return "other"


def phase_of(char_len: int) -> int:
    """Assign complexity curriculum phase (0=short, 1=medium, 2=long)."""
    if char_len < 800:
        return 0
    if char_len < 2500:
        return 1
    return 2


def build_curriculum(
    input_specs: Sequence[str],
    out_dir: Path,
    include_text: bool = False,
    val_every: int = 50,
) -> Dict[str, Any]:
    """Build deterministic stratified train/val JSONL files and SHA-256 manifest."""
    seen_hashes: set[str] = set()
    by_stratum: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    manifest_inputs: List[Dict[str, Any]] = []

    for spec in input_specs:
        if "=" not in spec:
            raise ValueError(f"bad input spec {spec!r}, expected SOURCE=PATH[:QUOTA]")
        source, rest = spec.split("=", 1)
        quota: Optional[int] = None
        path_str = rest
        if ":" in rest:
            maybe_path, maybe_quota = rest.rsplit(":", 1)
            if maybe_quota.isdigit():
                path_str, quota = maybe_path, int(maybe_quota)
        path = Path(path_str)
        read = kept = dup = bad = 0
        for row in load_jsonl(path):
            read += 1
            if quota is not None and kept >= quota:
                break
            norm = normalize(row, include_text=include_text)
            if norm is None:
                bad += 1
                continue
            messages, text = norm
            digest = hashlib.sha256(
                re.sub(r"\s+", " ", text.lower()).strip().encode("utf-8")
            ).hexdigest()
            if digest in seen_hashes:
                dup += 1
                continue
            seen_hashes.add(digest)
            lang = detect_lang(text)
            item = {
                "messages": messages,
                "_curriculum": {
                    "source": source,
                    "lang": lang,
                    "phase": phase_of(len(text)),
                    "char_len": len(text),
                    "devanagari_chars": len(DEVANAGARI_RE.findall(text)),
                    "combinadic_rank": row.get("combinadic_rank"),
                    "hamming_weight": row.get("hamming_weight"),
                    "sha256": digest,
                },
            }
            by_stratum[f"{source}:{lang}"].append(item)
            kept += 1
        manifest_inputs.append(
            {
                "source": source,
                "path": path.name,
                "quota": quota,
                "read": read,
                "kept": kept,
                "duplicates": dup,
                "skipped": bad,
            }
        )

    for items in by_stratum.values():
        items.sort(
            key=lambda x: (
                x["_curriculum"]["phase"],
                x["_curriculum"]["char_len"],
                x["_curriculum"]["sha256"],
            )
        )

    ordered: List[Dict[str, Any]] = []
    strata_names = sorted(by_stratum)
    for phase in (0, 1, 2):
        queues = {
            name: [x for x in by_stratum[name] if x["_curriculum"]["phase"] == phase]
            for name in strata_names
        }
        idx = {name: 0 for name in strata_names}
        active = True
        while active:
            active = False
            for name in strata_names:
                queue = queues[name]
                if idx[name] < len(queue):
                    ordered.append(queue[idx[name]])
                    idx[name] += 1
                    active = True

    train: List[Dict[str, Any]] = []
    val: List[Dict[str, Any]] = []
    for i, item in enumerate(ordered):
        if val_every > 0 and (i + 1) % val_every == 0:
            val.append(item)
        else:
            train.append(item)

    out_dir.mkdir(parents=True, exist_ok=True)
    hashes: Dict[str, str] = {}
    for split_name, data in (("train", train), ("val", val)):
        payload = "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in data)
        (out_dir / f"{split_name}.jsonl").write_text(payload, encoding="utf-8")
        hashes[split_name] = hashlib.sha256(payload.encode("utf-8")).hexdigest()

    manifest: Dict[str, Any] = {
        "inputs": manifest_inputs,
        "total_kept": len(ordered),
        "train": len(train),
        "val": len(val),
        "by_source": dict(Counter(x["_curriculum"]["source"] for x in ordered)),
        "by_lang": dict(Counter(x["_curriculum"]["lang"] for x in ordered)),
        "by_phase": dict(Counter(str(x["_curriculum"]["phase"]) for x in ordered)),
        "devanagari_examples": sum(
            1 for x in ordered if x["_curriculum"]["devanagari_chars"] > 0
        ),
        "sha256": hashes,
        "ordering": "phase(short->long) + round-robin(source:lang); inside stratum: length, sha256",
    }
    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return manifest


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--input",
        action="append",
        required=True,
        help="SOURCE=PATH[:QUOTA] (repeatable)",
    )
    ap.add_argument("--out-dir", required=True)
    ap.add_argument(
        "--include-text",
        action="store_true",
        help="accept raw {text} rows for continual pretraining",
    )
    ap.add_argument(
        "--val-every",
        type=int,
        default=50,
        help="every Nth ordered example goes to val (default 50 = 2%%)",
    )
    args = ap.parse_args()
    try:
        manifest = build_curriculum(
            args.input,
            Path(args.out_dir),
            include_text=args.include_text,
            val_every=args.val_every,
        )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(
        json.dumps(
            {
                k: manifest[k]
                for k in ("total_kept", "train", "val", "by_lang", "by_phase")
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

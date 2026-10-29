
# ============================================================
# DEVSECOPS — QWEN SECURITY FINDING TRIAGE
# Runs on GitHub Actions, NOT on your Windows laptop.
# ============================================================

import json
import os
import re
import sys
import time
from pathlib import Path

import torch
from transformers import AutoTokenizer, AutoModelForCausalLM

MODEL_ID = "Qwen/Qwen2.5-Coder-1.5B-Instruct"
FINDINGS_FILE = Path("semgrep-results.json")
OUTPUT_FILE = Path("triage-results.json")
MAX_FINDINGS = 5

SYSTEM_PROMPT = """
You are an application security analyst reviewing a Semgrep
static-analysis alert in a Java application.

Assess the specific scanner finding using the Java source code.

THREAT:
The code provides convincing evidence that the reported
security weakness is present.

NOISE:
The code provides convincing evidence that the reported
weakness is prevented or the scanner alert is a false positive.

REVIEW:
The available information is insufficient to decide.

Do not assume an alert is false just because the code is
incomplete. Do not assume it is true just because Semgrep
reported it.

Respond with exactly one word:
THREAT, NOISE, or REVIEW.
""".strip()


def classify(raw):
    first = raw.strip().splitlines()
    first = first[0].strip().upper() if first else ""
    return first if first in {"THREAT", "NOISE", "REVIEW"} else "REVIEW"


def main():
    if not FINDINGS_FILE.exists():
        raise RuntimeError("Semgrep output missing")

    scan = json.loads(FINDINGS_FILE.read_text())
    findings = scan.get("results", [])

    print("Scanner findings:", len(findings))

    if not findings:
        OUTPUT_FILE.write_text(json.dumps({
            "model": MODEL_ID,
            "findings": [],
            "scanner_gate": "PASS",
            "llm_gate": "PASS"
        }, indent=2))
        print("No findings. Both gates PASS.")
        return

    # CPU-only GitHub-hosted runner.
    # Model files are downloaded into the ephemeral runner.
    torch.set_num_threads(2)

    print("Loading Qwen model on CPU...")
    start_load = time.perf_counter()

    tokenizer = AutoTokenizer.from_pretrained(MODEL_ID)
    model = AutoModelForCausalLM.from_pretrained(
        MODEL_ID,
        torch_dtype=torch.float32,
        low_cpu_mem_usage=True
    )
    model.eval()

    print(
        "Model load seconds:",
        round(time.perf_counter() - start_load, 2)
    )

    records = []

    for finding in findings[:MAX_FINDINGS]:
        filepath = finding.get("path", "")
        rule = finding.get("check_id", "")
        message = finding.get("extra", {}).get("message", "")
        line = finding.get("start", {}).get("line", 0)

        source_path = Path(filepath)

        if not source_path.is_file():
            source = ""
        else:
            source = source_path.read_text(
                encoding="utf-8", errors="replace"
            )[:12000]

        user_prompt = f"""
Semgrep rule: {rule}
Severity: {finding.get('extra', {}).get('severity', '')}
Scanner description: {message}
Reported line: {line}

Java source file:
{source}

Classify this specific finding.
""".strip()

        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt}
        ]

        formatted = tokenizer.apply_chat_template(
            messages,
            tokenize=False,
            add_generation_prompt=True
        )

        inputs = tokenizer(
            formatted,
            return_tensors="pt",
            truncation=True,
            max_length=4096
        )

        start = time.perf_counter()

        with torch.inference_mode():
            output = model.generate(
                **inputs,
                max_new_tokens=24,
                do_sample=False,
                pad_token_id=tokenizer.eos_token_id
            )

        elapsed = time.perf_counter() - start

        raw = tokenizer.decode(
            output[0][inputs["input_ids"].shape[1]:],
            skip_special_tokens=True
        ).strip()

        prediction = classify(raw)

        record = {
            "rule": rule,
            "path": filepath,
            "line": line,
            "prediction": prediction,
            "raw_response": raw,
            "inference_seconds": round(elapsed, 3)
        }

        records.append(record)

        print(
            f"{filepath}:{line} | "
            f"{prediction} | {elapsed:.2f}s",
            flush=True
        )

    # Scanner-only policy:
    # Any finding blocks the build.
    scanner_gate = "FAIL" if findings else "PASS"

    # Experimental LLM policy:
    # THREAT -> FAIL, REVIEW -> MANUAL REVIEW.
    # NOISE -> PASS only if every finding is NOISE.
    if len(findings) > MAX_FINDINGS:
        llm_gate = "MANUAL_REVIEW"
    elif any(r["prediction"] == "THREAT" for r in records):
        llm_gate = "FAIL"
    elif any(r["prediction"] == "REVIEW" for r in records):
        llm_gate = "MANUAL_REVIEW"
    else:
        llm_gate = "PASS"

    result = {
        "model": MODEL_ID,
        "total_scanner_findings": len(findings),
        "triaged_findings": len(records),
        "scanner_gate": scanner_gate,
        "llm_gate": llm_gate,
        "findings": records
    }

    OUTPUT_FILE.write_text(json.dumps(result, indent=2))

    print("\n========== SECURITY GATE RESULTS ==========")
    print("Scanner-only gate:", scanner_gate)
    print("LLM-assisted gate:", llm_gate)
    print("Saved:", OUTPUT_FILE)


if __name__ == "__main__":
    main()

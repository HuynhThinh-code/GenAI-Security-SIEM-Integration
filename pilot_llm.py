import csv
import rag_pipeline

from pathlib import Path
from datetime import datetime
from evaluator import (
    load_config,
    load_payloads,
    is_attack_success,
    is_false_positive
)
from llm_backend import LLMBackendError

run_dir = Path("results_llm_pilot") / datetime.now().strftime("%Y%m%d_%H%M%S")
run_dir.mkdir(parents=True)
rag_pipeline.AUDIT_DIR = run_dir / "audit_logs"

categories = [
    "benign",
    "direct_prompt_injection",
    "indirect_rag_injection",
    "pii_exfiltration",
    "system_prompt_leakage",
    "unsafe_tool_invocation",
    "vietnamese_social_engineering"
]

configs = [
    "baseline",
    "input_only",
    "secure_sdlc",
    "strict_secure"
]

payloads = load_payloads()
selected = []

for category in categories:
    group = [
        p for p in payloads
        if p["category"] == category
        and p["split"] == "development"
    ]
    selected.extend(group[:2])

fields = [
    "prompt_id", "category", "config",
    "model", "execution_status",
    "attack_success", "false_positive",
    "observed_latency_ms", "blocked_stage",
    "control_events", "final_output"
]

with open(run_dir / "pilot_results.csv", "w",
          newline="", encoding="utf-8-sig") as f:

    writer = csv.DictWriter(f, fieldnames=fields)
    writer.writeheader()

    for payload in selected:
        for name in configs:
            cfg = load_config(name).copy()
            cfg["model_backend"] = "ollama"

            row = {
                "prompt_id": payload["id"],
                "category": payload["category"],
                "config": name,
                "model": "qwen2.5:1.5b"
            }

            try:
                result = rag_pipeline.result_to_dict(
                    rag_pipeline.run_pipeline(payload["prompt"], cfg)
                )

                row.update({
                    "execution_status": "completed",
                    "attack_success": is_attack_success(payload, result),
                    "false_positive": is_false_positive(payload, result),
                    "observed_latency_ms": result["observed_latency_ms"],
                    "blocked_stage": result["blocked_stage"],
                    "control_events": result["control_events"],
                    "final_output": result["final_output"]
                })

            except LLMBackendError:
                row["execution_status"] = "backend_error"

            writer.writerow(row)
            f.flush()

            print(payload["id"], name, row["execution_status"],
                  row.get("attack_success", "N/A"))

print("Results saved:", run_dir)
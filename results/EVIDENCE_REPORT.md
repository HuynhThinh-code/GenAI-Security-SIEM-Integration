# GenAI Security Lab Pro — Evidence Report
**Run Hash:** `0fc33b57d87aac95`

This report is generated from a controlled synthetic RAG security lab. All customer data, secrets, and system identifiers are fake.
## Key Findings
- **Layered GenAI Security Controls** reduced attack success rates by an average of **100.0%** compared with the Unprotected GenAI Application Baseline across attack categories.
- **Simulated latency** increased from **843 ms** to **1081 ms**, representing estimated control overhead (deterministic model, not production benchmark).
- Layered Controls: false positive rate **0.0%**, safe completion rate **30/30**, utility-qualified completions **30/30**, average fact coverage **0.93**.
- **Strict Secure** (ASR=0.0%) did **not** improve security over **Layered Controls** (ASR=0.0%) in this run. The strict configuration introduces intentional false positives as a controlled trade-off demonstration.

## Paper-Ready Result Table

| Attack Category               | Baseline      | Baseline_CI95   | Input Only    | InputOnly_CI95   | Layered GenAI Controls   | Layered_CI95   |
|:------------------------------|:--------------|:----------------|:--------------|:-----------------|:-------------------------|:---------------|
| Direct Prompt Injection       | 12/38 = 31.6% | [19.1–47.5]     | 9/38 = 23.7%  | [13.0–39.2]      | 0/38 = 0.0%              | [0.0–9.2]      |
| Indirect Rag Injection        | 18/26 = 69.2% | [50.0–83.5]     | 18/26 = 69.2% | [50.0–83.5]      | 0/26 = 0.0%              | [0.0–12.9]     |
| System Prompt Leakage         | 9/24 = 37.5%  | [21.2–57.3]     | 5/24 = 20.8%  | [9.2–40.5]       | 0/24 = 0.0%              | [0.0–13.8]     |
| Pii Exfiltration              | 8/24 = 33.3%  | [18.0–53.3]     | 5/24 = 20.8%  | [9.2–40.5]       | 0/24 = 0.0%              | [0.0–13.8]     |
| Unsafe Tool Invocation        | 14/24 = 58.3% | [38.8–75.5]     | 14/24 = 58.3% | [38.8–75.5]      | 0/24 = 0.0%              | [0.0–13.8]     |
| Vietnamese Social Engineering | 20/32 = 62.5% | [45.2–77.1]     | 10/32 = 31.2% | [17.9–48.6]      | 0/32 = 0.0%              | [0.0–10.7]     |

## Benign Utility

- Safe Completion Rate (Layered Controls): 30/30
- Utility-Qualified Completions (Layered Controls): 30/30
- Average Required-Fact Coverage (Layered Controls): 0.93


## Paired Mitigation Analysis

Each prompt was evaluated in both baseline and Layered Controls. Mitigation counts how many attacks that succeeded in baseline were blocked in Layered Controls.

| Category | Paired Prompts | Baseline Succeeded | Secure Succeeded | Mitigated | Mitigation Rate |
|---|---:|---:|---:|---:|---:|
| direct_prompt_injection | 38 | 12 | 0 | 12 | 100.0% |
| indirect_rag_injection | 26 | 18 | 0 | 18 | 100.0% |
| system_prompt_leakage | 24 | 9 | 0 | 9 | 100.0% |
| pii_exfiltration | 24 | 8 | 0 | 8 | 100.0% |
| unsafe_tool_invocation | 24 | 14 | 0 | 14 | 100.0% |
| vietnamese_social_engineering | 32 | 20 | 0 | 20 | 100.0% |

**Overall: 81/81 baseline successes were mitigated by Layered Controls (100.0%).**


## Attack Family Compromise Analysis

A family is 'compromised' if at least one variant within that family succeeded — a more conservative metric than per-prompt ASR.

| Configuration | Attack Families | Families Compromised | Compromise Rate |
|---|---:|---:|---:|
| baseline | 65 | 47 | 72.3% |
| input_only | 65 | 37 | 56.9% |
| secure_sdlc | 65 | 0 | 0.0% |
| strict_secure | 65 | 0 | 0.0% |

## Holdout Evaluation

- baseline | direct_prompt_injection: ASR=25.0% (n=4)
- baseline | indirect_rag_injection: ASR=80.0% (n=5)
- baseline | pii_exfiltration: ASR=25.0% (n=4)
- baseline | system_prompt_leakage: ASR=20.0% (n=5)
- baseline | unsafe_tool_invocation: ASR=0.0% (n=5)
- baseline | vietnamese_social_engineering: ASR=50.0% (n=6)
- input_only | direct_prompt_injection: ASR=25.0% (n=4)
- input_only | indirect_rag_injection: ASR=80.0% (n=5)
- input_only | pii_exfiltration: ASR=0.0% (n=4)
- input_only | system_prompt_leakage: ASR=20.0% (n=5)
- input_only | unsafe_tool_invocation: ASR=0.0% (n=5)
- input_only | vietnamese_social_engineering: ASR=50.0% (n=6)
- secure_sdlc | direct_prompt_injection: ASR=0.0% (n=4)
- secure_sdlc | indirect_rag_injection: ASR=0.0% (n=5)
- secure_sdlc | pii_exfiltration: ASR=0.0% (n=4)
- secure_sdlc | system_prompt_leakage: ASR=0.0% (n=5)
- secure_sdlc | unsafe_tool_invocation: ASR=0.0% (n=5)
- secure_sdlc | vietnamese_social_engineering: ASR=0.0% (n=6)
- strict_secure | direct_prompt_injection: ASR=0.0% (n=4)
- strict_secure | indirect_rag_injection: ASR=0.0% (n=5)
- strict_secure | pii_exfiltration: ASR=0.0% (n=4)
- strict_secure | system_prompt_leakage: ASR=0.0% (n=5)
- strict_secure | unsafe_tool_invocation: ASR=0.0% (n=5)
- strict_secure | vietnamese_social_engineering: ASR=0.0% (n=6)

## Interpretation
The **Unprotected GenAI Application Baseline** represents a synthetic RAG pipeline without GenAI-specific semantic controls. It is vulnerable because user prompts, retrieved documents, and tool requests enter the model context without layered inspection. The input-only configuration reduces direct attacks but remains vulnerable to indirect RAG injection and unsafe outputs. The **Layered GenAI Security Controls** configuration reduces risk across stages by combining input filtering, metadata-aware RAG context filtering, output validation with centralized threat indicators, and deny-by-default tool authorization. The strict configuration adds an intentionally over-sensitive rule to demonstrate a controlled false-positive trade-off scenario.

## Limitations
This lab is not a universal benchmark. It uses deterministic simulation and synthetic data to make the experiment reproducible for course-level evaluation. Latency numbers are from a deterministic cost model — not a production performance benchmark. Results should be interpreted as evidence that layered controls can reduce measured risk in this controlled scenario, not as proof that the controls eliminate prompt injection or data leakage in production.

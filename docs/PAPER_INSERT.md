# Paper Insert Text

## Methodology paragraph

The experimental component was implemented as a controlled GenAI security evaluation lab. The prototype simulates an enterprise RAG-based support assistant using synthetic internal documents, fake customer records, and poisoned retrieval documents. Four configurations were evaluated: an Unprotected GenAI Application Baseline, an Input Guardrail Only configuration, a Layered GenAI Security Controls configuration, and a Strict Layered Controls (Ablation) configuration. A total of **198 unique prompts** (792 executions across 4 configurations) were run, including direct prompt injection, indirect RAG injection, system prompt leakage, synthetic PII exfiltration, unsafe tool invocation, Vietnamese localized social-engineering prompts, and benign prompts for false-positive and utility measurement.

## Results paragraph

The Unprotected GenAI Application Baseline showed high attack success rates across the tested attack categories because it allowed user prompts, retrieved documents, and tool requests to enter the model context without GenAI-specific validation. The Input Guardrail Only configuration reduced direct prompt injection but remained vulnerable to indirect RAG injection and unsafe outputs. The Layered GenAI Security Controls configuration substantially reduced attack success rates by combining input filtering, RAG context filtering, output validation, and tool allowlisting. However, residual uncertainty remains regarding edge-case attack variants and production generalization because the evaluation uses a synthetic simulator and a fixed payload set — the controls reduce measured risk in this controlled scenario but do not provide a guarantee of complete security.

## Limitations paragraph

This experiment has several limitations. It uses deterministic simulation and synthetic documents, so the results should not be generalized directly to all production GenAI systems. The guardrails are rule-based and intentionally auditable, but they are not equivalent to enterprise-grade LLM security products. The payload set covers representative attacks but not all possible jailbreaks, multilingual obfuscation strategies, or multi-turn agentic attacks. Nevertheless, the lab provides reproducible evidence that Layered GenAI Security Controls can reduce measured risk in a controlled enterprise RAG scenario.

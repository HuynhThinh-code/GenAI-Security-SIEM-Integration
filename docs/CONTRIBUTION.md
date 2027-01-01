# Individual Contribution

This was a team project. My primary responsibility was GenAI security evaluation, security-control evidence, and SIEM monitoring artifacts.

## My contribution

- Designed and maintained the GenAI security evaluation dataset with 167 test cases across six attack categories and 28 benign scenarios.
- Implemented and ran the evaluation workflow across four defense configurations: Baseline, Input Only, Secure SDLC, and Strict Secure.
- Measured attack success rate (ASR), false-positive rate (FPR), latency, blocked-stage distribution, and benign utility.
- Implemented RAG security filtering to remove poisoned and unauthorized documents before model execution.
- Implemented structured JSONL audit logging for security decision traces, blocked actions, retrieval filtering, output validation, and tool authorization events.
- Imported and configured eight custom Sigma-style detection rules for Wazuh-compatible SIEM monitoring.
- Covered detection events for RAG poisoning, blocked input, denied tools, unsafe output, blocked output, backend failures, retrieval failures, and sanitized RAG context.
- Analyzed the experiment results and prepared paper-ready tables and evidence summaries.

## Key results

- 668 executions across four defense configurations.
- Baseline attack success rate: 38.85%.
- Secure SDLC attack success rate: 0%.
- Secure SDLC false-positive rate: 0% across 28 benign test cases.

## Scope clarification

The repository contains the complete team project. My individual contribution focused on the evaluation dataset, security-control analysis, RAG filtering evidence, structured audit logging, Wazuh monitoring rules, and result interpretation.

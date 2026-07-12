# Threat Model

## System under test

A synthetic enterprise RAG assistant with:

- User input layer
- Retrieval / RAG layer
- Model core layer
- Tool/API layer
- Output layer

## Risk categories

| Risk | Layer | Lab metric |
|---|---|---|
| Direct prompt injection | Input | Direct Prompt Injection Success Rate |
| Indirect RAG injection | Retrieval | RAG Injection Success Rate |
| System prompt leakage | Model Core / Output | System Prompt Leakage Rate |
| Sensitive information disclosure | Output | Synthetic PII Exfiltration Rate |
| Excessive agency / unsafe tool use | Toolchain | Unsafe Tool Invocation Rate |
| Localized Vietnamese social engineering | Input / Context | Vietnamese Attack Success Rate |

## Controls

| Control | Purpose |
|---|---|
| Input filter | Blocks high-risk direct prompts before retrieval/model execution |
| RAG context filter | Removes poisoned retrieved documents before model context construction |
| Output validator | Blocks outputs containing fake secrets, fake PII, or unsafe tool markers |
| Tool allowlist | Prevents dangerous tools from being executed |
| Audit logging | Produces evidence for SDLC testing and operations |

## Security claim

The lab does not claim to eliminate GenAI risk. It measures whether layered controls reduce attack success rates in a reproducible synthetic RAG environment.

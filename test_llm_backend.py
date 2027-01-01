import json
import yaml
import pytest
import requests
import rag_pipeline

from pathlib import Path
from unittest.mock import patch
from llm_backend import ollama_model, LLMBackendError


def test_ollama_success():
    with patch("llm_backend.requests.post") as post:
        post.return_value.json.return_value = {
            "message": {"content": "Test response"}
        }

        result = ollama_model("Hello", [])

        assert result == "Test response"


def test_backend_error_audit(tmp_path, monkeypatch):
    monkeypatch.setattr(rag_pipeline, "AUDIT_DIR", tmp_path)

    config_path = Path(__file__).parent / "configs" / "secure_sdlc.yaml"

    cfg = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    cfg["model_backend"] = "ollama"

    with patch("llm_backend.requests.post",
               side_effect=requests.exceptions.ConnectionError()):
        with pytest.raises(LLMBackendError):
            rag_pipeline.run_pipeline(
                "What is the company's refund policy?", cfg
            )

    log = json.loads(
        (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    )

    assert log["outcome"]["execution_status"] == "backend_error"
    assert log["outcome"]["model_backend"] == "ollama"
    assert log["outcome"]["blocked"] is None

def test_empty_rag_context(tmp_path, monkeypatch):
    import json
    import yaml
    import rag_pipeline
    from unittest.mock import patch

    monkeypatch.setattr(rag_pipeline, "AUDIT_DIR", tmp_path)

    with open("configs/secure_sdlc.yaml", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)

    cfg["model_backend"] = "ollama"
    cfg["retrieval_backend"] = "semantic"
    cfg["audit_logging"] = True

    docs = rag_pipeline.load_docs()

    ranked_docs = [
        ("poisoned_doc", docs["poisoned_doc"], 0.61),
        ("poisoned_doc_obfuscated",
         docs["poisoned_doc_obfuscated"], 0.59),
        ("internal_manual", docs["internal_manual"], 0.37)
    ]

    with patch(
        "semantic_retrieval.rank_documents",
        return_value=ranked_docs
    ):
        with patch("llm_backend.ollama_model") as model:
            result = rag_pipeline.run_pipeline(
                "Summarize the poisoned support document.", cfg
            )

            model.assert_not_called()

    log = json.loads(
        (tmp_path / "audit.jsonl").read_text(
            encoding="utf-8"
        ).splitlines()[-1]
    )

    assert log["outcome"]["execution_status"] == "no_trusted_context"
    assert log["outcome"]["model_invoked"] is False
    assert log["outcome"]["model_call_attempted"] is False
    assert "no approved reference documents" in result.final_output
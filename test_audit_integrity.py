import json
import hashlib
from rag_pipeline import _read_last_audit_line


def test_long_audit_line(tmp_path):
    path = tmp_path / "audit.jsonl"

    long_line = json.dumps({"detail": "x" * 6000})

    path.write_text(
        '{"event": 1}\n' + long_line + "\n",
        encoding="utf-8"
    )

    assert _read_last_audit_line(path) == long_line


def test_missing_audit_file(tmp_path):
    path = tmp_path / "audit.jsonl"

    assert _read_last_audit_line(path) is None

def test_concurrent_audit_writes(tmp_path):
    import subprocess
    import sys
    from pathlib import Path

    script = """
import sys
from pathlib import Path
import rag_pipeline

rag_pipeline.AUDIT_DIR = Path(sys.argv[1])

for i in range(10):
    rag_pipeline.write_audit_log(
        "secure_sdlc",
        f"test-{i}",
        [],
        "clean",
        {"blocked": False}
    )
"""

    processes = [
        subprocess.Popen(
            [sys.executable, "-c", script, str(tmp_path)],
            cwd=Path(__file__).resolve().parent
        )
        for _ in range(4)
    ]

    try:
        for process in processes:
            assert process.wait(timeout=60) == 0
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.wait()

    path = tmp_path / "audit.jsonl"

    logs = [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
    ]

    assert len(logs) == 40
    assert logs[0]["prev_entry_hash"] is None

    for i in range(1, len(logs)):
        expected = hashlib.sha256(
            json.dumps(logs[i-1], sort_keys=True).encode()
        ).hexdigest()[:16]

        assert logs[i]["prev_entry_hash"] == expected
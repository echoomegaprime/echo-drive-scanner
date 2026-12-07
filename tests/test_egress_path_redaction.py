"""Exercise both local knowledge stages with the legacy destinations configured."""

import asyncio
import os
import subprocess
import sys
from pathlib import Path


def test_environment_destinations_cannot_send_scan_knowledge(tmp_path):
    env = os.environ.copy()
    for name in ("SHARED_BRAIN", "KNOWLEDGE_FORGE", "MEMORY_PRIME"):
        env[f"DRIVESCAN_{name}_URL"] = "http://127.0.0.1:1"
    # Fresh imports matter because the historical destinations were cached on import.
    subprocess.run([sys.executable, "-m", "tests.test_egress_path_redaction", str(tmp_path)],
                   env=env, check=True, timeout=30)


async def exercise_stages(root):
    import socket
    from unittest.mock import patch

    from intelligence import assimilator
    from intelligence.ekm_generator import EKMGenerator
    from storage.db import IntelligenceDB
    from storage.models import FileRecord

    db = IntelligenceDB(root / "fixture.db")
    scan_id = db.create_scan([str(root)], "INTEL_FAST")
    for name in ("example.py", "extra.py"):
        path = root / name
        path.write_text("from fastapi import FastAPI\ndef example():\n    return 1\n")
        db.upsert_file(FileRecord(scan_id=scan_id, path=str(path), filename=name,
                                  parent_dir=str(root), size_bytes=path.stat().st_size))
    templates = root / "templates"
    templates.mkdir()

    # Stub sockets inside the running loop so its own local wakeup socket still works.
    with (patch.object(assimilator, "TEMPLATE_DIR", templates),
          patch.object(socket.socket, "connect", side_effect=AssertionError("unexpected connection")) as connect,
          patch.object(socket, "getaddrinfo", side_effect=AssertionError("unexpected DNS lookup")) as dns):
        generated = await EKMGenerator(db).generate(scan_id)
        analyzed = await assimilator.Assimilator(db).assimilate(scan_id)
    connect.assert_not_called()
    dns.assert_not_called()
    assert generated.incomplete_projects and generated.ekms_pushed == 0
    assert analyzed.files_processed == 2 and len(analyzed.code_analyses) == 2
    assert analyzed.templates_created > 0 and analyzed.knowledge_pushed == 0
    assert not generated.errors and not analyzed.errors


if __name__ == "__main__":
    asyncio.run(exercise_stages(Path(sys.argv[1])))

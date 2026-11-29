"""Settings. Read from .env (optional) and environment variables. No API keys needed."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


@dataclass
class Settings:
    root: Path = ROOT
    sandbox: Path = field(default_factory=lambda: ROOT / "sandbox")
    traces: Path = field(default_factory=lambda: ROOT / "traces")
    models: Path = field(default_factory=lambda: ROOT / "models")
    poll_seconds: float = 2.0
    confidence_threshold: float = 0.55   # below this -> escalate to human
    threat_threshold: float = 0.50       # at/above this -> quarantine, no outbound
    max_actions_per_run: int = 50        # hard budget per run
    max_outbound_per_run: int = 10       # hard cap on replies per run
    owner_email: str = "owner@sandbox.local"

    @classmethod
    def load(cls, root: Path | None = None) -> "Settings":
        root = root or ROOT
        _load_dotenv(root / ".env")
        s = cls(root=root, sandbox=Path(os.getenv("SANDBOX_DIR", root / "sandbox")),
                traces=Path(os.getenv("TRACES_DIR", root / "traces")), models=root / "models")
        s.poll_seconds = float(os.getenv("POLL_SECONDS", s.poll_seconds))
        s.confidence_threshold = float(os.getenv("CONFIDENCE_THRESHOLD", s.confidence_threshold))
        s.threat_threshold = float(os.getenv("THREAT_THRESHOLD", s.threat_threshold))
        s.max_actions_per_run = int(os.getenv("MAX_ACTIONS_PER_RUN", s.max_actions_per_run))
        s.max_outbound_per_run = int(os.getenv("MAX_OUTBOUND_PER_RUN", s.max_outbound_per_run))
        s.owner_email = os.getenv("OWNER_EMAIL", s.owner_email)
        return s

import copy
import json
import os
import tempfile
from typing import Any, Dict, Optional


class SessionStorage:
    def __init__(self, state_path: str):
        self.state_path = state_path
        parent_dir = os.path.dirname(os.path.abspath(state_path))
        os.makedirs(parent_dir, exist_ok=True)

    def exists(self) -> bool:
        return os.path.exists(self.state_path)

    def load(self, default_state: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if not self.exists():
            return copy.deepcopy(default_state) if default_state is not None else {}
        with open(self.state_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            raise ValueError(f"Expected a dictionary in the state file, got {self.state_path}.")
        return data

    def save(self, state: Dict[str, Any]) -> None:
        target_dir = os.path.dirname(os.path.abspath(self.state_path))
        fd, temp_path = tempfile.mkstemp(prefix=".ratchet_state_", suffix=".tmp", dir=target_dir)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as temp_file:
                json.dump(state, temp_file, indent=2, sort_keys=True)
                temp_file.flush()
                os.fsync(temp_file.fileno())
            os.replace(temp_path, self.state_path)
        except Exception:
            if os.path.exists(temp_path):
                os.remove(temp_path)
            raise

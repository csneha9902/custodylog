"""Download pinned public forensic datasets into gitignored data/."""

from __future__ import annotations

import subprocess
import urllib.request
from pathlib import Path

EVTX_REPO = "https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git"
EVTX_COMMIT = "4ceed2f4706daf601c212a8f91c113dd85349a2c"
LOGHUB_OPENSSH_URL = (
    "https://raw.githubusercontent.com/logpai/loghub/"
    "dd61d0952749ee7963bde24220d1be5ede023033/OpenSSH/OpenSSH_2k.log"
)


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    data_dir = root / "data"
    data_dir.mkdir(parents=True, exist_ok=True)

    evtx_dir = data_dir / "EVTX-ATTACK-SAMPLES"
    if not evtx_dir.exists():
        subprocess.run(["git", "clone", EVTX_REPO, str(evtx_dir)], check=True)
    subprocess.run(["git", "-C", str(evtx_dir), "checkout", EVTX_COMMIT], check=True)

    openssh_path = data_dir / "OpenSSH_2k.log"
    if not openssh_path.exists():
        urllib.request.urlretrieve(LOGHUB_OPENSSH_URL, openssh_path)

    print(f"Downloaded EVTX-ATTACK-SAMPLES@{EVTX_COMMIT[:8]} and OpenSSH_2k.log to {data_dir}")


if __name__ == "__main__":
    main()

"""Descarga una muestra de Loghub para investigación académica o técnica local."""

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import urlopen

_BASE = "https://raw.githubusercontent.com/logpai/loghub/dd61d0952749ee7963bde24220d1be5ede023033"
_FILES = (
    (
        "LICENSE",
        "LICENSE.loghub",
        553,
        "9ffa6ae259833cdc6e7ed8a0219fec72ef6455fb457b3c44096cb1ac1f0696d4",
    ),
    (
        "OpenSSH/OpenSSH_2k.log",
        "OpenSSH_2k.log",
        225216,
        "1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f",
    ),
)


def fetch(folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for remote_path, filename, size, expected_sha256 in _FILES:
        target = folder / filename
        exists = target.exists()
        if exists:
            with target.open("rb") as source:
                data = source.read(size + 1)
        else:
            with urlopen(f"{_BASE}/{remote_path}", timeout=20) as source:
                data = source.read(size + 1)

        if len(data) != size or sha256(data).hexdigest() != expected_sha256:
            raise ValueError(f"{filename} no coincide con el tamaño y SHA-256 esperados")
        if not exists:
            with TemporaryDirectory(dir=folder) as stage:
                staged = Path(stage) / "data"
                staged.write_bytes(data)
                staged.replace(target)


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    destination = root / "entrada" / "datasets" / "loghub-openssh"
    fetch(destination)
    print(destination.relative_to(root))

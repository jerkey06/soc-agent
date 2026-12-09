import hashlib
import io
import os

import pytest

from vigil_investigate.evidence.store import ArtifactStore

DATA = b"Failed password for jperez from 203.0.113.7\n" * 1000
SHA = hashlib.sha256(DATA).hexdigest()


def test_put_returns_hash_and_size_and_content_is_readable(tmp_path):
    store = ArtifactStore(tmp_path)
    assert store.put(io.BytesIO(DATA)) == (SHA, len(DATA))
    with store.open(SHA) as f:
        assert f.read() == DATA
    assert (tmp_path / SHA[:2] / SHA).is_file()


def test_stored_original_is_read_only(tmp_path):
    store = ArtifactStore(tmp_path)
    store.put(io.BytesIO(DATA))
    assert not os.access(tmp_path / SHA[:2] / SHA, os.W_OK)


def test_same_content_is_stored_once(tmp_path):
    store = ArtifactStore(tmp_path)
    store.put(io.BytesIO(DATA))
    assert store.put(io.BytesIO(DATA)) == (SHA, len(DATA))
    assert list((tmp_path / SHA[:2]).iterdir()) == [tmp_path / SHA[:2] / SHA]
    assert list((tmp_path / "tmp").iterdir()) == []


def test_empty_file(tmp_path):
    empty = hashlib.sha256(b"").hexdigest()
    assert ArtifactStore(tmp_path).put(io.BytesIO(b"")) == (empty, 0)


@pytest.mark.parametrize("bad", ["../../etc/passwd", SHA.upper(), SHA[:-1], SHA + "/../x", ""])
def test_rejects_anything_that_is_not_a_sha256(tmp_path, bad):
    with pytest.raises(ValueError):
        ArtifactStore(tmp_path).open(bad)


def test_missing_artifact(tmp_path):
    with pytest.raises(FileNotFoundError):
        ArtifactStore(tmp_path).open("0" * 64)


def test_failed_read_leaves_no_temp_file(tmp_path):
    class Broken(io.BytesIO):
        def read(self, *_):
            raise OSError("disco desconectado")

    store = ArtifactStore(tmp_path)
    with pytest.raises(OSError):
        store.put(Broken())
    assert list((tmp_path / "tmp").iterdir()) == []

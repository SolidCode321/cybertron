"""CT-05 (docs/security/round-1.md): model artifact integrity.

* the console records + exposes the sha256 of every artifact it loads (GET /model);
* deploy/fetch-model.sh verifies the release tarball against SHA256SUMS (or --sha256) and
  fails closed, installing nothing, on a mismatch or a missing checksum.
"""

import hashlib
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

from app.detection.models import get_model_bundle, load_models
from app.main import app
from tests.ml_fixtures import build_artifacts

REPO = Path(__file__).resolve().parents[2]
FETCH = REPO / "deploy" / "fetch-model.sh"
FILES = ("classifier.joblib", "anomaly.joblib", "model_card.json")


@pytest.fixture(scope="module")
def artifacts(tmp_path_factory):
    return build_artifacts(tmp_path_factory.mktemp("models"))


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_loaded_artifact_hashes_recorded_and_exposed(artifacts, client, user_headers, caplog):
    with caplog.at_level("INFO", logger="app.detection.models"):
        bundle = load_models(artifacts)
    assert bundle.loaded
    expected = {f: _sha(artifacts / f) for f in FILES}
    assert bundle.artifacts == expected
    assert bundle.info()["artifacts"] == expected
    for digest in expected.values():
        assert digest in caplog.text
    app.dependency_overrides[get_model_bundle] = lambda: bundle
    try:
        got = client.get("/api/v1/model", headers=user_headers).json()
    finally:
        app.dependency_overrides.pop(get_model_bundle, None)
    assert got["artifacts"] == expected


# ------------------------------------------------------------------ fetch-model.sh
needs_tools = pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("curl") and shutil.which("tar")),
    reason="bash/curl/tar required",
)


@pytest.fixture
def release(artifacts, tmp_path) -> Path:
    """A fake release directory: tarball + SHA256SUMS (as cybertron_ml.train writes it)."""
    rel = tmp_path / "release"
    rel.mkdir()
    tar_path = rel / "cybertron-model.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tar:
        for f in FILES:
            tar.add(artifacts / f, arcname=f)
    lines = [f"{_sha(tar_path)}  cybertron-model.tar.gz"]
    lines += [f"{_sha(artifacts / f)}  {f}" for f in FILES]
    (rel / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    return rel


def _fetch(release: Path, dest: Path, *extra: str) -> subprocess.CompletedProcess:
    url = (release / "cybertron-model.tar.gz").as_uri()
    return subprocess.run(  # noqa: S603 - fixed script, test-controlled arguments
        [shutil.which("bash") or "bash", str(FETCH), "--url", url, "--dir", str(dest), *extra],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


@needs_tools
def test_fetch_verifies_sha256sums(release, tmp_path):
    dest = tmp_path / "models"
    r = _fetch(release, dest)
    assert r.returncode == 0, r.stderr
    assert "sha256 OK" in r.stdout
    assert sorted(p.name for p in dest.iterdir()) == sorted(FILES)


@needs_tools
def test_fetch_fails_closed_on_tampered_tarball(release, tmp_path):
    tar_path = release / "cybertron-model.tar.gz"
    tar_path.write_bytes(tar_path.read_bytes() + b"\0tampered")
    dest = tmp_path / "models"
    r = _fetch(release, dest)
    assert r.returncode != 0
    assert "sha256 mismatch" in r.stderr
    assert not dest.exists() or not any(dest.iterdir())


@needs_tools
def test_fetch_fails_closed_without_sha256sums(release, tmp_path):
    (release / "SHA256SUMS").unlink()
    dest = tmp_path / "models"
    r = _fetch(release, dest)
    assert r.returncode != 0 and "SHA256SUMS" in r.stderr
    assert not dest.exists() or not any(dest.iterdir())


@needs_tools
def test_fetch_explicit_pin(release, tmp_path):
    (release / "SHA256SUMS").unlink()
    good = _sha(release / "cybertron-model.tar.gz")
    r = _fetch(release, tmp_path / "a", "--sha256", good.upper())
    assert r.returncode == 0, r.stderr
    r = _fetch(release, tmp_path / "b", "--sha256", "0" * 64)
    assert r.returncode != 0 and "sha256 mismatch" in r.stderr
    assert not (tmp_path / "b").exists() or not any((tmp_path / "b").iterdir())
    r = _fetch(release, tmp_path / "c", "--sha256", "nothex")
    assert r.returncode != 0


@needs_tools
def test_fetch_fails_closed_on_tampered_member(release, artifacts, tmp_path):
    """Tarball re-packed with a swapped classifier but SHA256SUMS updated only for the tarball."""
    evil = tmp_path / "evil"
    shutil.copytree(artifacts, evil)
    (evil / "classifier.joblib").write_bytes(b"not the real model")
    tar_path = release / "cybertron-model.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tar:
        for f in FILES:
            tar.add(evil / f, arcname=f)
    sums = (release / "SHA256SUMS").read_text().splitlines()
    sums[0] = f"{_sha(tar_path)}  cybertron-model.tar.gz"
    (release / "SHA256SUMS").write_text("\n".join(sums) + "\n")
    r = _fetch(release, tmp_path / "models")
    assert r.returncode != 0 and "classifier.joblib" in r.stderr

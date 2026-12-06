import hashlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from stage2_framework.layer_a_downloader import (
    ArtifactSpec,
    LayerADownloadError,
    download_artifact_atomic,
)


class _FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class TestLayerADownloader(unittest.TestCase):
    def test_streaming_download_and_sha256_verification(self):
        payload = b"synthetic wheel archive bytes v0.2.0"
        expected_sha = hashlib.sha256(payload).hexdigest()
        spec = ArtifactSpec(
            filename="synth_pkg-1.0.0-py3-none-any.whl",
            url="https://example.invalid/synth_pkg-1.0.0-py3-none-any.whl",
            expected_sha256=expected_sha,
            packagetype="bdist_wheel",
            size_bytes=len(payload),
        )
        with tempfile.TemporaryDirectory() as td:
            dest_dir = Path(td)
            rec = download_artifact_atomic(
                spec,
                dest_dir=dest_dir,
                stream_opener=lambda url, timeout: _FakeResp(payload),
            )
            self.assertEqual(rec["actual_sha256"], expected_sha)
            self.assertEqual((dest_dir / spec.filename).read_bytes(), payload)

    def test_failed_download_preserves_existing_file(self):
        original = b"original-good-file"
        bad_payload = b"corrupted-payload"
        spec = ArtifactSpec(
            filename="synth_pkg-1.0.0.tar.gz",
            url="https://example.invalid/synth_pkg-1.0.0.tar.gz",
            expected_sha256=hashlib.sha256(original).hexdigest(),
            packagetype="sdist",
        )
        with tempfile.TemporaryDirectory() as td:
            dest_dir = Path(td)
            target_file = dest_dir / spec.filename
            target_file.write_bytes(original)

            with self.assertRaises(LayerADownloadError):
                download_artifact_atomic(
                    spec,
                    dest_dir=dest_dir,
                    stream_opener=lambda url, timeout: _FakeResp(bad_payload),
                )
            # Pre-existing file must remain intact and no .tmp files left behind
            self.assertEqual(target_file.read_bytes(), original)
            leftover = [p.name for p in dest_dir.iterdir() if p.name.endswith(".tmp")]
            self.assertEqual(leftover, [])


if __name__ == "__main__":
    unittest.main()

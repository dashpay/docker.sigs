import base64
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import upload_sigs as sigs


DASHD = Path(__file__).resolve().parents[1] / "dashd"
DIGEST = "a" * 64
SIGNATURE = base64.b64encode(bytes.fromhex("3006020101020101"))


class SignaturesTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.sig = self.root / (DIGEST + ".cosig")
        self.sig.write_bytes(SIGNATURE + b"\n")
        self.payload = self.root / (DIGEST + ".payload")
        self.claims = {
            "critical": {
                "type": "cosign container image signature",
                "identity": {"docker-reference": "docker.io/dashpay/dashd"},
                "image": {"docker-manifest-digest": "sha256:" + DIGEST},
            },
            "optional": {"version": "24.0.6"},
        }
        self.write_claims()

    def write_claims(self):
        self.payload.write_text(json.dumps(self.claims, indent=2) + "\n", encoding="utf-8")

    def test_legacy_payload_hashes_match_published_layers(self):
        # Docker Hub layer digests bind the exact historical serialization.
        expected = {
            "2ecdabd9": "71b24bf93fb39fa8dba4201cd5c9f3637b43c6228147b99de0248387755a8943",
            "53d987ba": "78a238110434fa3b2cb23b2e96b5838b3e26990362c3ac6c2c8ac9d90b33ffb1",
            "56798f74": "14b7d80c6d5ae799cca396bc437f1209a720d9e2e6fcee5a6aa57febd1a08b18",
            "8879d442": "ef5e0d46e0e024c6803fa97a4e93c5fb9a2ab0d12cf43e25690fff8ac08d2851",
            "e4240ae9": "1f978645e582df7eebd8fb022746c6b3050e6028de051662aafecf0a99520d16",
            "ec25272e": "b26429536aee31cb992093e58491c8868de93fbce3d641ae249634cab3b52fd8",
        }
        self.sig.unlink()
        self.payload.unlink()
        for prefix in expected:
            real, = DASHD.glob(prefix + "*.cosig")
            shutil.copy(real, self.root)
        records = sigs.validate(self.root)
        self.assertEqual({s.digest for s in records}, sigs.LEGACY)
        self.assertEqual({s.digest[:8]: hashlib.sha256(s.payload).hexdigest()
                          for s in records}, expected)

    def test_requires_matching_files(self):
        self.sig.unlink()
        with self.assertRaisesRegex(ValueError, "missing .cosig"):
            sigs.validate(self.root)
        self.sig.write_bytes(SIGNATURE)
        self.payload.unlink()
        with self.assertRaisesRegex(ValueError, "missing .payload"):
            sigs.validate(self.root)

    def test_invalid_names_and_symlinks(self):
        for name in ("a.cosig", "B" * 64 + ".payload", "c" * 64 + ".COSIG"):
            with self.subTest(name=name):
                path = self.root / name
                path.touch()
                with self.assertRaises(ValueError):
                    sigs.validate(self.root)
                path.unlink()
        self.sig.unlink()
        self.sig.symlink_to(next(DASHD.glob("*.cosig")))
        with self.assertRaises(ValueError):
            sigs.validate(self.root)

    def test_accepts_hub_aliases_and_version_grammar(self):
        for prefix in ("", "index.docker.io/", "docker.io/", "registry-1.docker.io/"):
            for version in ("0.0.0", "24.0.6-rc.1", "1.0.0-alpha.0",
                            "0.1.0-dev.7", "999999999.0.0-beta.999999999"):
                with self.subTest(prefix=prefix, version=version):
                    self.claims["critical"]["identity"]["docker-reference"] = prefix + "dashpay/dashd"
                    self.claims["optional"]["version"] = version
                    self.write_claims()
                    record, = sigs.validate(self.root)
                    self.assertEqual(record.version, version)
                    self.assertEqual(record.payload, self.payload.read_bytes())

    def test_rejects_invalid_claims(self):
        critical = self.claims["critical"]
        cases = [
            (critical, "type", ["wrong", None]),
            (critical["identity"], "docker-reference", [
                "Docker.io/dashpay/dashd", "docker.ıo/dashpay/dashd", 1,
                "dashpay/dashd:latest", "dashpay/dashd@sha256:" + DIGEST, "dashpay/other",
            ]),
            (critical["image"], "docker-manifest-digest", ["sha256:" + "b" * 64, DIGEST]),
            (self.claims["optional"], "version", [
                ["24.0.6"], None, "00.0.1", "1.2.1234567890", "1.1.1-rc.1234567890",
                "1.2.3-dev.01", "1.0.2\n", "1.2.3٤",
            ]),
            (self.claims, "optional", [{}, None, []]),
            (critical, "identity", [[], None]),
        ]
        for parent, key, values in cases:
            old = parent[key]
            for value in values:
                with self.subTest(key=key, value=value):
                    parent[key] = value
                    self.write_claims()
                    with self.assertRaises(ValueError):
                        sigs.validate(self.root)
            parent[key] = old

    def test_strict_json_and_size(self):
        body = self.payload.read_bytes()
        for bad in (b"[]", b"\xff", body + b"{}", body + b" " * (8193 - len(body)),
                    body.replace(b'"optional":', b'"optional": null, "optional":'),
                    body.replace(b'"version":', br'"vers\u0069on":null,"version":'),
                    body.replace(b'"version":', b'"extra":[{"x":0,"x":1}],"version":'),
                    body.replace(b'"version":', b'"extra": NaN, "version":')):
            with self.subTest(payload=bad[:80]):
                self.payload.write_bytes(bad)
                with self.assertRaises(ValueError):
                    sigs.validate(self.root)
        self.payload.write_bytes(body.ljust(8192))
        self.assertEqual(len(sigs.validate(self.root)[0].payload), 8192)

    def test_requires_canonical_base64_and_bounded_der(self):
        noncanonical = SIGNATURE[:-2] + b"F="
        self.assertEqual(base64.b64decode(noncanonical), base64.b64decode(SIGNATURE))
        for bad in (b"", b"!!!!", noncanonical, SIGNATURE + b" ", SIGNATURE + b"\n\n",
                    base64.b64encode(b"x" * 129), base64.b64encode(b"wrong DER")):
            with self.subTest(signature=bad):
                self.sig.write_bytes(bad)
                with self.assertRaises(ValueError):
                    sigs.validate(self.root)

    def upload_inputs(self):
        record, = sigs.validate(self.root)
        layer = {"digest": "sha256:" + hashlib.sha256(self.payload.read_bytes()).hexdigest(),
                 "mediaType": sigs.MEDIA_TYPE,
                 "annotations": {sigs.ANNOTATION: SIGNATURE.decode()}}
        return record, layer

    @patch("scripts.upload_sigs.subprocess.run")
    @patch("scripts.upload_sigs.fetch_manifest")
    def test_matching_pair_skips_write_and_still_verifies_version(self, fetch, run):
        record, layer = self.upload_inputs()
        fetch.return_value = {"layers": [layer, layer]}
        sigs.upload(record, DASHD / "dashd.pub")
        self.assertEqual([c.args[0][1] for c in run.call_args_list], ["verify", "verify"])
        fetch.assert_called_once_with(DIGEST)
        self.assertIn("version=24.0.6", run.call_args.args[0])
        self.assertNotIn("--signature", run.call_args.args[0])

    @patch("scripts.upload_sigs.subprocess.run")
    @patch("scripts.upload_sigs.fetch_manifest")
    def test_partial_matches_attach_once_and_require_fresh_exact_pair(self, fetch, run):
        record, layer = self.upload_inputs()
        partial = {"layers": [dict(layer, annotations={}), dict(layer, digest="sha256:" + "0" * 64),
                              dict(layer, mediaType="application/octet-stream")]}
        for before in (None, partial):
            for after in (None, partial, {"layers": [layer]}):
                with self.subTest(before=before, after=after):
                    calls = []

                    def cosign(cmd, *, check):
                        self.assertTrue(check)
                        calls.append(cmd[1])
                        if "--signature" in cmd:
                            self.assertEqual(Path(cmd[cmd.index("--signature") + 1]).read_bytes(), SIGNATURE)
                            self.assertEqual(Path(cmd[cmd.index("--payload") + 1]).read_bytes(), record.payload)

                    run.side_effect = cosign
                    fetch.side_effect = [before, after]
                    if after and layer in after["layers"]:
                        sigs.upload(record, DASHD / "dashd.pub")
                        self.assertEqual(calls, ["verify", "attach", "verify"])
                    else:
                        with self.assertRaisesRegex(ValueError, "readback"):
                            sigs.upload(record, DASHD / "dashd.pub")
                        self.assertEqual(calls, ["verify", "attach"])
                    self.assertEqual([c.args for c in fetch.call_args_list], [(DIGEST,), (DIGEST,)])
                    fetch.reset_mock()

    @patch("scripts.upload_sigs.subprocess.run")
    @patch("scripts.upload_sigs.fetch_manifest")
    def test_failed_detached_verification_never_attaches(self, fetch, run):
        record, _ = self.upload_inputs()
        run.side_effect = subprocess.CalledProcessError(1, "cosign verify")
        with self.assertRaises(subprocess.CalledProcessError):
            sigs.upload(record, DASHD / "dashd.pub")
        self.assertEqual([c.args[0][1] for c in run.call_args_list], ["verify"])

    @patch("scripts.upload_sigs.HTTPSConnection")
    def test_registry_errors_and_redirects_stop_the_lookup(self, connect):
        connection = connect.return_value
        response = connection.getresponse.return_value.__enter__.return_value
        for status in (302, 307, 401, 403, 429, 500):
            with self.subTest(status=status):
                response.status = status
                with self.assertRaisesRegex(ValueError, f"HTTP {status}"):
                    sigs.get_json("registry-1.docker.io", "/manifest", {"Authorization": "Bearer test"},
                                  allow_missing=True)
                connect.assert_called_once_with("registry-1.docker.io", timeout=30)
                connection.request.assert_called_once()
                connect.reset_mock()
        response.status = 404
        self.assertIsNone(sigs.get_json("registry-1.docker.io", "/manifest", {}, allow_missing=True))
        with self.assertRaisesRegex(ValueError, "HTTP 404"):
            sigs.get_json("auth.docker.io", "/token", {})

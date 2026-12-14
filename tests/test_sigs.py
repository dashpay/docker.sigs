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


ROOT = Path(__file__).resolve().parents[1]
DASHD = ROOT / "dashd"
RELEASE_DIGEST = "89d7f16dc4f8b17ddf6b25b695d28adc15d51a8c95f30c670f1e0ffefd412e65"
YUBICO_PIV_ROOT_SHA256 = "63ECE914E54DD87915F34033C85AF4C0696BA1512F8ADD66CED738331207B546"
DIGEST = "a" * 64
SIGNATURE = base64.b64encode(bytes.fromhex("3006020101020101"))


class SignaturesTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name, "dashd")
        self.root.mkdir()
        self.private_key = Path(directory.name, "signing.key")
        subprocess.run(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout",
                        "-out", self.private_key], check=True)
        subprocess.run(["openssl", "pkey", "-in", self.private_key, "-pubout",
                        "-out", self.root / "dashd.pub"], check=True)
        self.sig = self.root / (DIGEST + ".cosig")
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
        self.sign_payload()

    def sign_payload(self):
        raw = subprocess.check_output(["openssl", "dgst", "-sha384", "-sign",
                                       self.private_key, self.payload])
        self.sig.write_bytes(base64.b64encode(raw) + b"\n")

    def test_offline_validation_binds_exact_payload_and_signature(self):
        self.assertEqual(len(sigs.validate(self.root)), 1)
        original = self.payload.read_bytes()
        self.payload.write_bytes(original + b" ")
        with self.assertRaisesRegex(ValueError, "signature verification failed"):
            sigs.validate(self.root)
        self.payload.write_bytes(original)
        self.sig.write_bytes(next(DASHD.glob("*.cosig")).read_bytes())
        with self.assertRaisesRegex(ValueError, "signature verification failed"):
            sigs.validate(self.root)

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
        shutil.copy(DASHD / "dashd-p256.pub", self.root)
        for prefix in expected:
            real, = DASHD.glob(prefix + "*.cosig")
            shutil.copy(real, self.root)
        records = sigs.validate(self.root)
        self.assertEqual({s.digest for s in records}, sigs.LEGACY)
        self.assertEqual({s.digest[:8]: hashlib.sha256(s.payload).hexdigest()
                          for s in records}, expected)
        first, second, *_ = sorted(self.root.glob("*.cosig"))
        first.write_bytes(second.read_bytes())
        with self.assertRaisesRegex(ValueError, "signature verification failed"):
            sigs.validate(self.root)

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
                self.sign_payload()
                with self.assertRaises(ValueError):
                    sigs.validate(self.root)
        self.payload.write_bytes(body.ljust(8192))
        self.sign_payload()
        self.assertEqual(len(sigs.validate(self.root)[0].payload), 8192)

    def test_requires_canonical_base64_and_bounded_der(self):
        noncanonical = SIGNATURE[:-2] + b"F="
        self.assertEqual(base64.b64decode(noncanonical), base64.b64decode(SIGNATURE))
        for bad in (b"", b"!!!!", noncanonical, SIGNATURE + b" ", SIGNATURE + b"\n\n",
                    base64.b64encode(b"x" * 129), base64.b64encode(b"wrong DER")):
            with self.subTest(signature=bad):
                self.sig.write_bytes(bad)
                with self.assertRaises(ValueError):
                    sigs.read_signature(self.sig)

    def upload_inputs(self):
        record = sigs.Signature(DIGEST, self.payload.read_bytes(),
                                self.sig.read_text().strip(), "24.0.6", sigs.current_key(self.root))
        layer = {"digest": "sha256:" + hashlib.sha256(self.payload.read_bytes()).hexdigest(),
                 "mediaType": sigs.MEDIA_TYPE,
                 "annotations": {sigs.ANNOTATION: record.signature}}
        return record, layer

    @patch("scripts.upload_sigs.subprocess.run")
    @patch("scripts.upload_sigs.fetch_manifest")
    def test_matching_pair_skips_write_and_still_verifies_version(self, fetch, run):
        record, layer = self.upload_inputs()
        run.return_value.stdout = json.dumps([{}, self.claims]).encode()
        fetch.return_value = {"layers": [layer, layer]}
        sigs.upload(record)
        self.assertEqual([c.args[0][1] for c in run.call_args_list], ["verify-blob", "verify"])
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

                    def cosign(cmd, *, check, stdout=None):
                        self.assertTrue(check)
                        calls.append(cmd[1])
                        if "--signature" in cmd:
                            self.assertEqual(Path(cmd[cmd.index("--signature") + 1]).read_text(), record.signature)
                            payload = cmd[-1] if cmd[1] == "verify-blob" else cmd[cmd.index("--payload") + 1]
                            self.assertEqual(Path(payload).read_bytes(), record.payload)
                        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps([self.claims]).encode())

                    run.side_effect = cosign
                    fetch.side_effect = [before, after]
                    if after and layer in after["layers"]:
                        sigs.upload(record)
                        self.assertEqual(calls, ["verify-blob", "attach", "verify"])
                    else:
                        with self.assertRaisesRegex(ValueError, "readback"):
                            sigs.upload(record)
                        self.assertEqual(calls, ["verify-blob", "attach"])
                    self.assertEqual([c.args for c in fetch.call_args_list], [(DIGEST,), (DIGEST,)])
                    fetch.reset_mock()

    @patch("scripts.upload_sigs.subprocess.run")
    @patch("scripts.upload_sigs.fetch_manifest")
    def test_failed_detached_verification_never_attaches(self, fetch, run):
        record, _ = self.upload_inputs()
        run.side_effect = subprocess.CalledProcessError(1, "cosign verify")
        with self.assertRaises(subprocess.CalledProcessError):
            sigs.upload(record)
        self.assertEqual([c.args[0][1] for c in run.call_args_list], ["verify-blob"])
        fetch.assert_not_called()

    @patch("scripts.upload_sigs.subprocess.run")
    @patch("scripts.upload_sigs.fetch_manifest")
    def test_post_attach_requires_expected_claims_in_one_verified_signature(self, fetch, run):
        record, layer = self.upload_inputs()
        critical = self.claims["critical"]
        wrong_identity = dict(critical, identity={"docker-reference": "other/dashd"})
        for output in ([], self.claims, [{"subject": [], "predicateType": "attestation"}],
                       [dict(self.claims, critical=dict(critical, type="attestation"))],
                       [dict(self.claims, critical=dict(critical, identity={}))],
                       [dict(self.claims, critical=dict(critical, image={}))],
                       [dict(self.claims, critical=dict(critical, image={"docker-manifest-digest": "sha256:" + "b" * 64}))],
                       [dict(self.claims, optional=None)], [dict(self.claims, optional={"version": "23.0.0"})],
                       [dict(self.claims, critical=wrong_identity), dict(self.claims, optional={})]):
            with self.subTest(output=output):
                fetch.side_effect = [None, {"layers": [layer]}]
                run.return_value.stdout = json.dumps(output).encode()
                with self.assertRaisesRegex(ValueError, "verified.*claims"):
                    sigs.upload(record)

    @patch("scripts.upload_sigs.subprocess.run")
    @patch("scripts.upload_sigs.fetch_manifest")
    def test_legacy_also_requires_verified_simple_signing_claims(self, fetch, run):
        digest = min(sigs.LEGACY)
        record = sigs.Signature(digest, sigs.legacy_payload(digest),
                                (DASHD / (digest + ".cosig")).read_text().strip(), None,
                                sigs.legacy_key(DASHD))
        fetch.return_value = {"layers": [{"digest": "sha256:" + hashlib.sha256(record.payload).hexdigest(),
                                          "mediaType": sigs.MEDIA_TYPE,
                                          "annotations": {sigs.ANNOTATION: record.signature}}]}
        run.return_value.stdout = b"[{}]"
        with self.assertRaisesRegex(ValueError, "verified.*claims"):
            sigs.upload(record)
        run.return_value.stdout = b"[" + record.payload + b"]"
        sigs.upload(record)
        self.assertNotIn("-a", run.call_args.args[0])
        for call in run.call_args_list:
            args = call.args[0]
            self.assertEqual(args[args.index("--key") + 1], str(DASHD / "dashd-p256.pub"))
            self.assertEqual(args[args.index("--signature-digest-algorithm") + 1], "sha256")
            self.assertNotIn("--insecure-ignore-tlog=true", args)

    @patch("scripts.upload_sigs.subprocess.run")
    @patch("scripts.upload_sigs.fetch_manifest")
    def test_current_key_verifies_sha384_without_rekor(self, fetch, run):
        record, layer = self.upload_inputs()
        fetch.return_value = {"layers": [layer]}
        run.return_value.stdout = json.dumps([self.claims]).encode()
        sigs.upload(record)
        for call in run.call_args_list:
            args = call.args[0]
            self.assertEqual(args[args.index("--key") + 1], str(self.root / "dashd.pub"))
            self.assertEqual(args[args.index("--signature-digest-algorithm") + 1], "sha384")
            self.assertIn("--insecure-ignore-tlog=true", args)

    def test_versioned_payload_signed_by_legacy_key_is_rejected(self):
        legacy = Path(self.private_key.parent, "legacy.key")
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout",
                        "-out", legacy], check=True)
        subprocess.run(["openssl", "pkey", "-in", legacy, "-pubout",
                        "-out", self.root / "dashd-p256.pub"], check=True)
        raw = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", legacy, self.payload])
        self.sig.write_bytes(base64.b64encode(raw) + b"\n")
        with self.assertRaisesRegex(ValueError, "signature verification failed"):
            sigs.validate(self.root)

    def test_repository_signatures_use_expected_keys(self):
        records = {r.digest: r for r in sigs.validate(DASHD)}
        self.assertLessEqual(sigs.LEGACY | {RELEASE_DIGEST}, set(records))
        self.assertEqual(records[RELEASE_DIGEST].version, "24.0.6")
        for digest, record in records.items():
            legacy = digest in sigs.LEGACY
            self.assertEqual(record.key, sigs.legacy_key(DASHD) if legacy else sigs.current_key(DASHD))
            self.assertEqual(record.version is None, legacy)

    def test_attestation_binds_current_key_to_yubikey(self):
        root = ROOT / "attestations" / "yubico-piv-root.pem"
        attestations = ROOT / "attestations" / "dashd"
        fingerprint = subprocess.check_output(["openssl", "x509", "-in", root, "-noout",
                                               "-fingerprint", "-sha256"], text=True)
        self.assertEqual(fingerprint.strip().split("=")[1].replace(":", ""), YUBICO_PIV_ROOT_SHA256)
        attested = subprocess.check_output(["openssl", "x509", "-in", attestations / "slot-9c.pem",
                                            "-pubkey", "-noout"])
        self.assertEqual(attested, (DASHD / "dashd.pub").read_bytes())
        subprocess.run(["openssl", "verify", "-CAfile", root, "-untrusted",
                        attestations / "intermediate-f9.pem", attestations / "slot-9c.pem"],
                       check=True, capture_output=True)
        der = subprocess.check_output(["openssl", "x509", "-in", attestations / "slot-9c.pem",
                                       "-outform", "DER"])
        policy = bytes.fromhex("060a2b0601040182c40a0308") + bytes.fromhex("04020302")
        self.assertIn(policy, der)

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

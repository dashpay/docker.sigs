"""Validate detached Dash Core signatures and publish missing pairs to Docker Hub."""

import argparse
import base64
from contextlib import closing
from dataclasses import dataclass
import hashlib
from http.client import HTTPSConnection
import json
from pathlib import Path
import re
import subprocess
import tempfile


REPOSITORY = "dashpay/dashd"
KEY_DIR = Path("dashd")
KEY_FILES = ("dashd.pub", "dashd.pub.asc", "dashd-p256.pub", "dashd-p256.pub.asc")
MEDIA_TYPE = "application/vnd.dev.cosign.simplesigning.v1+json"
ANNOTATION = "dev.cosignproject.cosign/signature"
MANIFEST_TYPES = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
CLAIM_TYPE = "cosign container image signature"
REFERENCE = re.compile(r"(?:(?:docker\.io|index\.docker\.io|registry-1\.docker\.io)/)?dashpay/dashd")
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
VERSION = re.compile(rf"{NUMBER}\.{NUMBER}\.{NUMBER}(?:-(?:rc|beta|alpha|dev)\.{NUMBER})?")
FILENAME = re.compile(r"([0-9a-f]{64})\.(cosig|payload)")
LEGACY = {
    "2ecdabd9ca886ab7394ea3b409bed169cd80e0f3016a1d319a62007eecd64e9d",
    "53d987bafd38e3374ac6c5caec9d6080f9df97754f068d0d13ef948ba843888c",
    "56798f74faca0a2f1d51692341d9f7d687915ae0a74f88d5ef75ae5f3423f6b1",
    "8879d4423b1dcbad5b898f8c56ea8a5c6bc006892f1f71a5051684a70d86cf53",
    "e4240ae930bd791b6ed279b9306b93b19a4f9ffc0d1d14607bb3c47730fa1919",
    "ec25272e9a76d8a999e6ff900d25441245502fd64d435f9d3c7ba1cb0343066d",
}


@dataclass(frozen=True)
class Key:
    path: Path
    digest: str
    tlog: bool


def current_key(directory):
    return Key(directory / "dashd.pub", "sha384", False)


def legacy_key(directory):
    return Key(directory / "dashd-p256.pub", "sha256", True)


@dataclass(frozen=True)
class Signature:
    digest: str
    payload: bytes
    signature: str
    version: str | None
    key: Key


def read_bounded(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path} exceeds {limit} bytes")
    return data


def read_signature(path):
    # 128 DER bytes need at most 172 base64 characters and an optional final LF.
    encoded = read_bounded(path, 173).removesuffix(b"\n")
    der = base64.b64decode(encoded, validate=True)
    if base64.b64encode(der) != encoded or len(der) > 128:
        raise ValueError("expected canonical base64 and at most 128 DER bytes")
    # At this size the SEQUENCE and both positive INTEGERs use single-byte lengths.
    if len(der) < 8 or der[:2] != bytes((0x30, len(der) - 2)):
        raise ValueError("invalid ECDSA DER sequence")
    offset = 2
    for _ in range(2):
        if offset + 2 > len(der) or der[offset] != 0x02:
            raise ValueError("expected DER integer")
        size = der[offset + 1]
        value = der[offset + 2:offset + 2 + size]
        if len(value) != size or not value or value[0] & 0x80 or (
            value[0] == 0 and (size == 1 or value[1] < 0x80)
        ):
            raise ValueError("invalid positive DER integer")
        offset += 2 + size
    if offset != len(der):
        raise ValueError("trailing data in DER sequence")
    return encoded.decode("ascii")


def unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def invalid_constant(value):
    raise ValueError(f"invalid JSON constant {value}")


def load_json(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys,
                      parse_constant=invalid_constant)


def check_claims(obj, digest, *, versioned):
    try:
        critical = obj["critical"]
        claim_type = critical["type"]
        reference = critical["identity"]["docker-reference"]
        manifest = critical["image"]["docker-manifest-digest"]
        version = obj["optional"]["version"] if versioned else None
    except (KeyError, TypeError) as error:
        raise ValueError("missing or malformed payload claims") from error
    if claim_type != CLAIM_TYPE:
        raise ValueError("unexpected critical.type")
    if not isinstance(reference, str) or not REFERENCE.fullmatch(reference):
        raise ValueError("unexpected docker-reference")
    if manifest != "sha256:" + digest:
        raise ValueError("docker-manifest-digest does not match filename")
    if versioned and (not isinstance(version, str) or not VERSION.fullmatch(version)):
        raise ValueError("invalid optional.version")
    return version


def legacy_payload(digest):
    claims = {
        "critical": {
            "identity": {"docker-reference": "index.docker.io/" + REPOSITORY},
            "image": {"docker-manifest-digest": "sha256:" + digest},
            "type": CLAIM_TYPE,
        },
        "optional": None,
    }
    return json.dumps(claims, separators=(",", ":")).encode("ascii")


def cosign_key_args(key):
    args = ["--key", str(key.path), "--signature-digest-algorithm", key.digest]
    return args if key.tlog else args + ["--insecure-ignore-tlog=true"]


def verify_offline(key, signature, payload):
    with tempfile.TemporaryDirectory() as tmp:
        raw_der = Path(tmp, "signature.der")
        raw_der.write_bytes(base64.b64decode(signature, validate=True))
        message = Path(tmp, "payload")
        message.write_bytes(payload)
        result = subprocess.run(["openssl", "dgst", "-" + key.digest, "-verify", key.path, "-signature",
                                 raw_der, message], capture_output=True, text=True)
        if result.returncode:
            raise ValueError(f"OpenSSL signature verification failed: {result.stderr.strip() or result.stdout.strip()}")


def validate(directory):
    files = {}
    for path in sorted(directory.iterdir()):
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"expected a regular file: {path}")
        if path.name in KEY_FILES:
            continue
        match = FILENAME.fullmatch(path.name)
        if not match:
            raise ValueError(f"unexpected filename: {path}")
        digest, extension = match.groups()
        files.setdefault(digest, {})[extension] = path

    records = []
    for digest, paths in files.items():
        if "cosig" not in paths:
            raise ValueError(f"{digest}: missing .cosig")
        try:
            signature = read_signature(paths["cosig"])
            if "payload" in paths:
                payload = read_bounded(paths["payload"], 8192)
                version = check_claims(load_json(payload), digest, versioned=True)
                key = current_key(directory)
            elif digest in LEGACY:
                payload, version, key = legacy_payload(digest), None, legacy_key(directory)
            else:
                raise ValueError("missing .payload")
            verify_offline(key, signature, payload)
        except (ValueError, RecursionError) as error:
            raise ValueError(f"{digest}: {error}") from error
        records.append(Signature(digest, payload, signature, version, key))
    return records


def get_json(host, path, headers, *, allow_missing=False):
    # HTTPSConnection never follows redirects. The bearer token stays on the registry host.
    with closing(HTTPSConnection(host, timeout=30)) as conn:
        conn.request("GET", path, headers=headers)
        with conn.getresponse() as response:
            if response.status == 404 and allow_missing:
                return None
            if response.status != 200:
                raise ValueError(f"GET {host}{path}: HTTP {response.status}")
            data = json.load(response)
            if not isinstance(data, dict):
                raise ValueError(f"GET {host}{path}: expected a JSON object")
            return data


def fetch_manifest(digest):
    auth = get_json("auth.docker.io", f"/token?service=registry.docker.io&scope=repository:{REPOSITORY}:pull", {})
    return get_json("registry-1.docker.io", f"/v2/{REPOSITORY}/manifests/sha256-{digest}.sig",
                    {"Authorization": "Bearer " + auth["token"], "Accept": MANIFEST_TYPES},
                    allow_missing=True)


def contains_pair(manifest, payload_hash, signature):
    if manifest is None:
        return False
    layers = manifest.get("layers")
    if not isinstance(layers, list):
        raise ValueError("registry manifest has no layer list")
    return any(layer.get("mediaType") == MEDIA_TYPE and layer.get("digest") == payload_hash
               and layer.get("annotations", {}).get(ANNOTATION) == signature for layer in layers)


def verify_published(record, image):
    verify = ["cosign", "verify", "--output=json", *cosign_key_args(record.key)]
    if record.version is not None:
        verify.extend(["-a", "version=" + record.version])
    result = subprocess.run(verify + [image], check=True, stdout=subprocess.PIPE)
    entries = load_json(result.stdout)
    if isinstance(entries, list):
        for entry in entries:
            try:
                version = check_claims(entry, record.digest, versioned=record.version is not None)
            except ValueError:
                continue
            if version == record.version:
                return
    raise ValueError(f"{image}: no verified signature has the expected simple-signing claims")


def upload(record):
    image = f"docker.io/{REPOSITORY}@sha256:{record.digest}"
    payload_hash = "sha256:" + hashlib.sha256(record.payload).hexdigest()

    # Cosign attaches signature file contents verbatim, including any final newline.
    with tempfile.TemporaryDirectory() as tmp:
        payload = Path(tmp, "payload")
        signature = Path(tmp, "signature")
        payload.write_bytes(record.payload)
        signature.write_bytes(record.signature.encode("ascii"))
        subprocess.run(["cosign", "verify-blob", *cosign_key_args(record.key), "--signature",
                        str(signature), str(payload)], check=True)
        if not contains_pair(fetch_manifest(record.digest), payload_hash, record.signature):
            subprocess.run(["cosign", "attach", "signature", "--payload", str(payload),
                            "--signature", str(signature), image], check=True)
            if not contains_pair(fetch_manifest(record.digest), payload_hash, record.signature):
                raise ValueError(f"{image}: signature pair missing on registry readback")
    verify_published(record, image)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("validate", "upload"))
    args = parser.parse_args()
    try:
        records = validate(KEY_DIR)
        print(f"Validated {len(records)} signature files.", flush=True)
        if args.command == "upload":
            for record in records:
                upload(record)
    except ValueError as error:
        parser.exit(1, f"{error}\n")

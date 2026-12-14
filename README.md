# Docker.sigs

## Motivation

This repo serves as a location to upload and preserve detached signatures, which are then uploaded to the respective respository on dockerhub. This allows users to validate the the docker images they are using have been inspected, if not built, by the person who should've built it.

## Repos

(dashd)[dashd] Docker image hosting Dash Core.

## Keys

- `dashd/dashd.pub` is the current key: ECDSA P-384, generated on Pasta's YubiKey in PIV slot 9C with PIN and touch required for every signature. `attestations/dashd/` holds the YubiKey attestation for it. The attestation chains to [Yubico's PIV root CA](https://developers.yubico.com/PIV/Introduction/PIV_attestation.html) (`attestations/yubico-piv-root.pem`) and shows the key was generated on the device with PIN and touch policy ALWAYS, so it can't be exported through the card interface. The YubiKey's firmware (5.4.3) is affected by [YSA-2024-03 (EUCLEAK)](https://www.yubico.com/support/security-advisories/ysa-2024-03/), so someone holding the device, its PIN and lab equipment could in principle extract the key. Signatures use SHA-384 and have no Rekor entry.
- `dashd/dashd-p256.pub` is the retired P-256 key that signed the six historical entries from 20.1.1 through 22.1.0.

Pasta's PGP key signs both public keys (`.asc`).

## Steps to Sign

Set `digest` to the **multi-arch index digest** for the release. This is the SHA-256 of the manifest list covering both `linux/amd64` and `linux/arm64`. Use the 64 lowercase hex characters without the `sha256:` prefix. Set `version` to the release version. From the repository root, with `ykman` installed and the YubiKey plugged in:

```sh
cosign generate -a "version=${version}" "docker.io/dashpay/dashd@sha256:${digest}" > "dashd/${digest}.payload"
"$(brew --prefix ykman)/libexec/bin/python" -I scripts/piv_sign.py <yubikey-serial> "dashd/${digest}.payload"
python3 scripts/upload_sigs.py validate
```

Commit both `<digest>.payload` and `<digest>.cosig`. The upload workflow attaches the signature to Docker Hub after the commit reaches `master`.

## Steps to Validate

Prepare a keyring containing only Pasta's release key. Obtain `pasta.pgp` from a trusted checkout of `dashpay/guix.sigs`, confirm its fingerprint against your independently trusted fingerprint for Pasta, then convert the key to a binary keyring. [Pasta's builder key](https://github.com/dashpay/guix.sigs/blob/master/builder-keys/pasta.pgp)

```sh
gpg --dearmor --output pasta-only.gpg /path/to/guix.sigs/builder-keys/pasta.pgp
```

From the repository root, set `digest` to the multi-arch index digest and `version` to the release you expect. Use Cosign 2.6, because Cosign 3 can't verify these SHA-384 signatures. Run the following in Bash. A successful check prints `true` and exits with status zero. It authenticates `dashd.pub` and requires one verified signature to name the repository, digest and version together.

```bash
set -o pipefail
version=24.0.6
gpgv --keyring ./pasta-only.gpg dashd/dashd.pub.asc dashd/dashd.pub &&
  cosign verify --output=json --key dashd/dashd.pub --signature-digest-algorithm sha384 \
    --insecure-ignore-tlog=true -a "version=${version}" \
    "dashpay/dashd@sha256:${digest}" |
  jq -e --arg digest "sha256:${digest}" --arg version "${version}" '
    type == "array" and any(.[];
      .critical.type == "cosign container image signature" and
      (.critical.identity["docker-reference"] |
        IN("dashpay/dashd", "docker.io/dashpay/dashd", "index.docker.io/dashpay/dashd", "registry-1.docker.io/dashpay/dashd")) and
      .critical.image["docker-manifest-digest"] == $digest and
      .optional.version == $version)'
```

For the six historical entries that contain only a `.cosig` file, use `dashd/dashd-p256.pub` and its `.asc`, drop `--signature-digest-algorithm`, `--insecure-ignore-tlog` and `-a`, and drop the `and .optional.version == $version` condition. Their signatures authenticate the repository and digest only.


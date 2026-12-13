# Docker.sigs

## Motivation

This repo serves as a location to upload and preserve detached signatures, which are then uploaded to the respective respository on dockerhub. This allows users to validate the the docker images they are using have been inspected, if not built, by the person who should've built it.

## Repos

(dashd)[dashd] Docker image hosting Dash Core.

## Steps to Sign

Use Cosign 2. From the `dashd/` directory, set `digest` to the image's 64-character lowercase SHA-256 digest (without the `sha256:` prefix). Replace `24.0.6` with the release version.

```sh
cosign sign --key path/to/priv/key/dashd.key -a version=24.0.6 \
  --output-payload "${digest}.payload" --output-signature "${digest}.cosig" \
  --upload=false "docker.io/dashpay/dashd@sha256:${digest}"
```

Commit both `<digest>.payload` and `<digest>.cosig` to `dashd/` exactly as generated. Leave the default Rekor submission enabled so standard `cosign verify` can find the transparency log entry. The upload workflow attaches the signature to Docker Hub after the commit reaches `master`.

## Steps to Validate

From the repository root, authenticate the Cosign public key using the release signer's independently trusted OpenPGP key. Then set `digest` to the image digest and verify the expected release version.

```sh
gpg --verify dashd/dashd.pub.asc dashd/dashd.pub
cosign verify --key dashd/dashd.pub -a version=24.0.6 "dashpay/dashd@sha256:${digest}"
```

The six historical entries that contain only a `.cosig` file can be verified by digest with the same key, omitting the version annotation.


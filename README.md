# Docker.sigs

## Motivation

This repo serves as a location to upload and preserve detached signatures, which are then uploaded to the respective respository on dockerhub. This allows users to validate the the docker images they are using have been inspected, if not built, by the person who should've built it.

## Repos

(dashd)[dashd] Docker image hosting Dash Core.

## Steps to Sign

Use Cosign 2.6 or newer. Cosign 3 switched to the new bundle format by default, so the command keeps the legacy flags that produce the detached `.payload` and `.cosig` files. From the `dashd/` directory, set `digest` to the **multi-arch index digest** for the release. This is the SHA-256 of the manifest list covering both `linux/amd64` and `linux/arm64`. Use the 64 lowercase hex characters without the `sha256:` prefix. Replace `24.0.6` with the release version.

```sh
cosign sign --key path/to/priv/key/dashd.key -a version=24.0.6 \
  --new-bundle-format=false --use-signing-config=false \
  --output-payload "${digest}.payload" --output-signature "${digest}.cosig" \
  --upload=false "docker.io/dashpay/dashd@sha256:${digest}"
```

Commit both `<digest>.payload` and `<digest>.cosig` to `dashd/` exactly as generated. Leave the default Rekor submission enabled so standard `cosign verify` can find the transparency log entry. The upload workflow attaches the signature to Docker Hub after the commit reaches `master`.

## Steps to Validate

Prepare a keyring containing only Pasta's release key. Obtain `pasta.pgp` from a trusted checkout of `dashpay/guix.sigs`, confirm its fingerprint against your independently trusted fingerprint for Pasta, then convert the key to a binary keyring. [Pasta's builder key](https://github.com/dashpay/guix.sigs/blob/master/builder-keys/pasta.pgp)

```sh
gpg --dearmor --output pasta-only.gpg /path/to/guix.sigs/builder-keys/pasta.pgp
```

From the repository root, set `digest` to the multi-arch index digest and `version` to the release you expect. Run the following in Bash. A successful check prints `true` and exits with status zero. It authenticates `dashd.pub` and requires one verified signature to name the repository, digest and version together.

```bash
set -o pipefail
version=24.0.6
gpgv --keyring ./pasta-only.gpg dashd/dashd.pub.asc dashd/dashd.pub &&
  cosign verify --output=json --key dashd/dashd.pub -a "version=${version}" \
    "dashpay/dashd@sha256:${digest}" |
  jq -e --arg digest "sha256:${digest}" --arg version "${version}" '
    type == "array" and any(.[];
      .critical.type == "cosign container image signature" and
      (.critical.identity["docker-reference"] |
        IN("dashpay/dashd", "docker.io/dashpay/dashd", "index.docker.io/dashpay/dashd", "registry-1.docker.io/dashpay/dashd")) and
      .critical.image["docker-manifest-digest"] == $digest and
      .optional.version == $version)'
```

For the six historical entries that contain only a `.cosig` file, omit the `-a` option and the `and .optional.version == $version` condition. Their signatures authenticate the repository and digest only.


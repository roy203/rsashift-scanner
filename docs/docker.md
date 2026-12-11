# Container image

The repository includes a `Dockerfile` for running the scanner without a
local Python installation. **No image is published.** Publishing to a
registry is a release step that has not been authorised, so you build the
image yourself.

```sh
docker build -t rsashift:local .
docker run --rm --network none --read-only \
  -v "$PWD:/src:ro" rsashift:local scan /src --format sarif > rsashift.sarif
```

- Both base images (`python:3.13-slim` and the `uv` build tool) are pinned by
  digest. Runtime dependencies are installed from `uv.lock` with hash checking.
- The scanner runs as user `10001`, not root.
- The scan needs no network (`--network none`) and no writable filesystem
  (`--read-only`). Mount the target read-only (`:ro`). Write reports to
  stdout, or mount a separate writable directory for `--output`.
- Scanning a remote GitHub target (`gh:owner/repo@ref`) needs network
  access and a writable temporary directory for the downloaded archive:

  ```sh
  docker run --rm --read-only --tmpfs /tmp:size=512m \
    rsashift:local scan gh:owner/repo@main --format json
  ```

The `docker` workflow builds the image and runs a smoke scan on every pull
request. It never pushes the image.

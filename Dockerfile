# RSAShift scanner container image (NFR-06).
#
# Build:  docker build -t rsashift:local .
# Run:    docker run --rm --network none --read-only -v "$PWD:/src:ro" rsashift:local scan /src
#
# Both base images are pinned by digest. The runtime image needs no network
# and runs as an unprivileged user; the scanned tree is mounted read-only.
# This image is not published to any registry (publishing is a release gate).

FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS build
COPY --from=ghcr.io/astral-sh/uv:0.13.12@sha256:9a080616fc96583cc7014041433121eec66b0e00d255a25b4d9ba81397716fbb /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    VIRTUAL_ENV=/opt/venv
WORKDIR /build
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
# Runtime dependencies come from uv.lock with hashes; the project itself is
# installed from the wheel built here.
RUN uv venv /opt/venv \
 && uv export --frozen --no-dev --no-emit-project --format requirements-txt -o /tmp/requirements.txt \
 && uv pip install --require-hashes -r /tmp/requirements.txt \
 && uv build --wheel -o /dist \
 && uv pip install --no-deps /dist/*.whl

FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
LABEL org.opencontainers.image.title="rsashift" \
      org.opencontainers.image.description="Cryptographic inventory and post-quantum readiness scanner" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /opt/venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
RUN useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin rsashift
USER 10001:10001
WORKDIR /src
ENTRYPOINT ["rsashift"]
CMD ["scan", "/src"]

# Build with an independently recorded official python image digest.
# Example: docker build --build-arg BASE_IMAGE=python@sha256:<verified> ...
# The build stops unless BASE_IMAGE is pinned by digest. The reference is kept in the OCI base-image label,
# which scripts/provision-runtime.py requires before it records the worker image ID.
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
ARG BASE_IMAGE
# BASE_IMAGE must be exactly one non-empty line equal to its own grep match; the line count also rules out a
# multi-line value whose every line matches. The label is only what this build declares about itself.
RUN [ -n "${BASE_IMAGE}" ] && [ "$(printf '%s\n' "${BASE_IMAGE}" | grep -c '')" = 1 ] \
    && [ "$(printf '%s\n' "${BASE_IMAGE}" | grep -Ex '[^@[:space:]]+@sha256:[0-9a-f]{64}')" = "${BASE_IMAGE}" ] \
    || { echo "BASE_IMAGE must be pinned by digest: <name>@sha256:<64 hex>" >&2; exit 1; } \
    && mkdir -p /rootfs
COPY glibc.py /glibc.py
USER _apt
RUN python3 -I /glibc.py download
USER root
COPY runtime.py /build-runtime.py
RUN --network=none python3 -I /build-runtime.py
RUN --network=none python3 -I /glibc.py project

FROM scratch
ARG BASE_IMAGE
LABEL org.opencontainers.image.base.name="${BASE_IMAGE}"
COPY --from=0 /rootfs/ /
ENV PATH=/usr/local/bin
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DO_NOT_TRACK=1 \
    LANGSMITH_TRACING=false LANGCHAIN_TRACING_V2=false PROMPTFOO_DISABLE_TELEMETRY=1
USER 65533:65533
WORKDIR /tmp
ENTRYPOINT ["python3"]

# patchbay's image with the out-of-tree patchbay-ssh collector and ssh client.
#
# PATCHBAY_VERSION picks the release (0.50.0 is the first release with the
# plugin contract this collector uses). To build on another image, set
# PATCHBAY_IMAGE instead.
ARG PATCHBAY_VERSION=0.50.0
ARG PATCHBAY_IMAGE=ghcr.io/dsmorgan/patchbay:${PATCHBAY_VERSION}
FROM ${PATCHBAY_IMAGE}
USER root
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/*
COPY . /tmp/plugin
# keep every library that patchbay uses at the version it was tested with
RUN uv pip freeze --python /app/.venv/bin/python | grep -v '^patchbay' > /tmp/pins.txt
RUN uv pip install --python /app/.venv/bin/python --no-cache --constraints /tmp/pins.txt \
    /tmp/plugin && rm -rf /tmp/plugin /tmp/pins.txt
USER 10001:10001

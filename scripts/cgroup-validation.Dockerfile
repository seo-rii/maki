# Build from a context containing this file and freshly built release artifacts:
#   maki, libmaki_nbdkit.so (normal build, without fake-provider).
# The base tag and the nbdkit package are not pinned: each build takes what
# Debian serves that day. cgroup-validation.py records the image's nbdkit,
# libc6 and base-files versions, and the host's libnbd, in results.json.
FROM debian:trixie-slim
RUN apt-get update -q && apt-get install -y -q --no-install-recommends nbdkit \
    && rm -rf /var/lib/apt/lists/*
COPY maki libmaki_nbdkit.so /opt/maki/
RUN chmod 0555 /opt/maki/maki /opt/maki/libmaki_nbdkit.so

# Orion for CI: `orion review` (and the rest of the CLI) with Joern inside. Neo4j is NOT in this image;
# run it beside the container (a service container in CI) and point NEO4J_URI at it.
#
#   docker build -t orion:new-day .
#   docker run --rm --network host -v "$PWD:/repo" orion:new-day review --repo /repo --base HEAD~1 --head HEAD --no-model
# Java 17: what the development machine runs Joern on.
FROM eclipse-temurin:17-jre AS java

FROM python:3.12-slim
# The Joern version Orion's segment script is pinned to (orion/graph/joern_scripts/emit_segments.sc) and
# the one the development machine runs. The per-file cache key includes it.
ARG JOERN_VERSION=4.0.569

COPY --from=java /opt/java/openjdk /opt/java/openjdk
ENV JAVA_HOME=/opt/java/openjdk \
    PATH=/opt/java/openjdk/bin:$PATH \
    JOERN_HOME=/opt/joern/joern-cli \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends git curl unzip ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL -o /tmp/joern-cli.zip \
       "https://github.com/joernio/joern/releases/download/v${JOERN_VERSION}/joern-cli.zip" \
    && mkdir -p /opt/joern && unzip -q /tmp/joern-cli.zip -d /opt/joern && rm /tmp/joern-cli.zip \
    && test -x /opt/joern/joern-cli/joern-parse \
    # the checkout under review is mounted from the host, so git sees another owner
    && git config --system --add safe.directory '*'

WORKDIR /opt/orion
COPY pyproject.toml README.md ./
COPY orion ./orion
RUN pip install ".[semantic]"

WORKDIR /repo
ENTRYPOINT ["orion"]

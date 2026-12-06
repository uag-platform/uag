FROM python:3.15-slim AS builder

WORKDIR /build
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip install --no-cache-dir --prefix=/install .

FROM python:3.15-slim

LABEL org.opencontainers.image.title="UAG Platform" \
      org.opencontainers.image.description="Universal AI Governance (UAG) Platform — Deterministic Governance & Execution Firewall for Enterprise AI Agents" \
      org.opencontainers.image.source="https://github.com/uag-platform/uag" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="0.5.2"

RUN useradd --create-home --uid 10001 uag \
    && mkdir -p /var/lib/uag /etc/uag /etc/uag/tls \
    && chown -R 10001:10001 /var/lib/uag /etc/uag
WORKDIR /app
COPY --from=builder /install /usr/local
COPY LICENSE NOTICE ./
COPY schemas ./schemas

USER 10001
ENV PYTHONUNBUFFERED=1
EXPOSE 8080 8081 8082 4318
ENTRYPOINT ["uag"]
CMD ["--help"]

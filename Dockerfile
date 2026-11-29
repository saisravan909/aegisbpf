# syntax=docker/dockerfile:1
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    make \
    clang \
    llvm \
    libbpf-dev \
    linux-libc-dev \
    ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace/aegisbpf

COPY pyproject.toml Makefile README.md ARTIFACT.md LICENSE .gitignore ./
COPY compiler/ ./compiler/
COPY oracle/ ./oracle/
COPY policies/ ./policies/
COPY testbed/ ./testbed/
COPY benchmarks/ ./benchmarks/
COPY docs/ ./docs/
COPY tests/ ./tests/

RUN make compile

CMD ["make", "reproduce"]

# Dockerfile for testing swift-openssl on Linux
FROM swift:6.1-jammy

# Pipe output through tail for readable logs without losing the failure: in
# the default /bin/sh a pipeline's exit status is the last command's alone,
# so `swift test | tail` would report success even when the tests fail.
# pipefail makes the first failing command decisive again.
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# Install build dependencies
RUN echo "=== Installing build dependencies ===" \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        git \
        make \
        pkg-config \
    && rm -rf /var/lib/apt/lists/* \
    && echo "=== Dependencies installed ==="

WORKDIR /workspace

# Copy source code
COPY . .

# Verify Swift version
RUN echo "=== Swift Version ===" && swift --version

# Build first (separate step for clearer logging)
RUN echo "=== Building ===" \
    && swift build -v 2>&1 | tail -100 \
    && echo "=== Build complete ==="

# Run tests
RUN echo "=== Running Tests ===" \
    && swift test -v 2>&1 | tail -200 \
    && echo "=== Tests complete ==="

# Build and test the validation helper — the zero-dependency nested package the
# vendoring pipeline evaluates verification evidence with; Linux parity is a
# constitutional requirement for it, and the container is the Linux host.
RUN echo "=== Testing the validation helper ===" \
    && swift test --package-path Development/Vendoring/Verifier 2>&1 | tail -30 \
    && echo "=== Validation helper tests complete ==="

CMD ["swift", "test"]

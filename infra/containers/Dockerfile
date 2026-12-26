FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
# H-02: official startup verifies kernel.lock at boot.
COPY kernel.lock ./kernel.lock
# C-03: published weights loaded (verified) from the local model dir;
# absent/corrupt weights are a declared rules mode in /api/status.
COPY artifacts/hf/model ./artifacts/hf/model
RUN pip install --no-cache-dir .
ENV UAOXXX_KERNEL_LOCK=/app/kernel.lock \
    UAOXXX_MODEL_DIR=/app/artifacts/hf/model
USER nobody
ENTRYPOINT ["uaoxxx"]

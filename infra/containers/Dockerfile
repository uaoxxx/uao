FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml requirements.txt ./
COPY src ./src
# Official startup verifies kernel.lock AND its owner signature
# (kernel.lock.sig) at boot; both must be in the image (M-11/M-12).
COPY kernel.lock ./kernel.lock
COPY kernel.lock.sig ./kernel.lock.sig
# Published weights load (verified) from the local model dir; absent/
# corrupt weights or no approved latest = declared rules mode.
COPY artifacts/hf/model ./artifacts/hf/model
# Pinned runtime deps first (requirements.txt), then the package
# itself without re-resolving unpinned ranges from pyproject.
RUN pip install --no-cache-dir -r requirements.txt \
 && pip install --no-cache-dir --no-deps .
# State and anchor-key directories live on SEPARATE volumes in compose;
# pre-create them owned by the runtime user so a fresh named volume
# inherits writable ownership (M-13). The anchor key must NOT live
# inside the state directory (the kernel refuses that at boot).
RUN mkdir -p /var/lib/uaoxxx /var/lib/uaoxxx-anchor \
 && chown nobody:nogroup /var/lib/uaoxxx /var/lib/uaoxxx-anchor
ENV UAOXXX_KERNEL_LOCK=/app/kernel.lock \
    UAOXXX_MODEL_DIR=/app/artifacts/hf/model
USER nobody
ENTRYPOINT ["uaoxxx"]

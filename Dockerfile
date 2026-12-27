# Minimal offline execution container for the Saved-Record Verifier prototype.
# Build once, then verify committed artifacts or run tests with networking disabled:
#   docker run --rm --network=none dhs-saved-record-verifier-poc python3 run_demo.py --replay-only --trusted-key results/verify_key.pub
#   docker run --rm --network=none dhs-saved-record-verifier-poc pytest -q
# For independent verification of an external bundle, mount a pinned public key and pass --trusted-key /path/to/trusted.pub.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install pinned dependencies during image build; runtime verification needs no network access.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Disable outbound proxy settings after dependency installation for offline runtime execution.
ENV NO_PROXY=* \
    HTTP_PROXY= \
    HTTPS_PROXY=

COPY LICENSE NOTICE README.md pyproject.toml verifier.py run_demo.py case_management_verifier.py contractor_offboarding_demo.py ./
COPY tests ./tests
COPY results ./results

RUN useradd --create-home --shell /bin/bash verifier && \
    chown -R root:root /app && \
    chmod -R a+rX,go-w /app

USER verifier

CMD ["python3", "run_demo.py", "--replay-only", "--trusted-key", "results/verify_key.pub"]

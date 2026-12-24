# STAND-IN for a product's containers, for the test server only. Not part of anything shipped to a client.
ARG PYTHON_IMAGE=python:3.12-slim
FROM ${PYTHON_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
COPY requirements-manager.lock /tmp/requirements.lock
RUN python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --require-hashes --no-deps -r /tmp/requirements.lock && rm /tmp/requirements.lock
COPY standin/ /app/standin/
WORKDIR /app
CMD ["/opt/venv/bin/uvicorn", "standin.service.service:app", "--host", "0.0.0.0", "--port", "8000"]

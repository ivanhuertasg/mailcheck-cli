FROM python:3.12-slim AS build
WORKDIR /app
COPY pyproject.toml README.md ./
COPY mailcheck ./mailcheck
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir -e . \
    && rm -rf /opt/venv/lib/python3.12/site-packages/pip \
    && rm -rf /opt/venv/lib/python3.12/site-packages/pip-*.dist-info \
    && rm -rf /opt/venv/lib/python3.12/site-packages/setuptools \
    && rm -rf /opt/venv/lib/python3.12/site-packages/setuptools-*.dist-info

FROM python:3.12-slim
WORKDIR /app
COPY --from=build /app /app
COPY --from=build /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
ENTRYPOINT ["mailcheck"]

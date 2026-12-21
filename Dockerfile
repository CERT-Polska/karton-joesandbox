FROM python:3.14-slim-trixie

WORKDIR /app/service

COPY pyproject.toml ./
COPY karton ./karton
RUN pip install --no-cache-dir .

ENTRYPOINT ["karton-joesandbox"]

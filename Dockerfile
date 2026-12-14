FROM python:3.12-slim

RUN useradd --system --uid 10001 --no-create-home margo
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY margo_labyrinth ./margo_labyrinth
RUN pip install --no-cache-dir --no-deps .

USER margo
EXPOSE 8088
ENTRYPOINT ["margo-labyrinth", "--http-host", "0.0.0.0", "--http-port", "8088"]

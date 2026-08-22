FROM python:3.12-slim

LABEL org.opencontainers.image.title="Apollo"
LABEL org.opencontainers.image.description="Safe, honest web security testing framework"
LABEL org.opencontainers.image.authors="Hesam Jamali"

WORKDIR /app
COPY pyproject.toml requirements.txt ./
COPY apollo ./apollo
RUN pip install --no-cache-dir . && \
    useradd -m -u 10001 apollo

USER apollo
ENTRYPOINT ["apollo"]
CMD ["--help"]

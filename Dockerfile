FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app
RUN useradd --create-home --uid 10001 appuser
COPY --chown=appuser:appuser . /app
RUN mkdir -p /app/downloads /app/.data \
    && python3 /app/build_bundle.py \
    && chown -R appuser:appuser /app/downloads /app/.data
USER appuser
EXPOSE 8080
CMD ["python3", "/app/server.py"]

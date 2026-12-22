FROM python:3.12-slim
WORKDIR /app
RUN useradd --create-home --uid 10001 aura && mkdir -p /app/state && chown -R aura:aura /app
COPY --chown=aura:aura src ./src
COPY --chown=aura:aura benchmarks ./benchmarks
ENV PYTHONPATH=/app/src PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER aura
CMD ["python3","-m","aura","doctor"]

FROM ubuntu:26.04
ARG HTTP_PROXY=
ARG HTTPS_PROXY=
ARG NO_PROXY=localhost,127.0.0.1
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
ARG GIT_HASH=unknown
ENV GIT_HASH=${GIT_HASH}
RUN apt-get update && apt-get install -y --no-install-recommends python3 tmux ca-certificates openssl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY entry.py /app/entry.py
EXPOSE 8765
CMD ["python3", "entry.py"]

FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends clang && rm -rf /var/lib/apt/lists/* \
 && useradd -r -u 10001 aegis && mkdir /data && chown aegis /data
WORKDIR /opt/aegis
COPY aegis ./aegis
USER aegis
ENV AEGIS_CONFIG=/data/aegis.toml
EXPOSE 8443
CMD ["python", "-m", "aegis", "serve"]

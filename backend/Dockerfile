# LabForge's backend. Built and started by docker-compose.yml in the folder above, which builds it from
# the repository root so that ProtoDiff (../protodiff) and RealityReplay (../realityreplay) are in the image
# too: their tabs do their work here. backend/Dockerfile.dockerignore keeps the build to those folders.
# Terraform is not in this image, so labs on Proxmox and AWS need the backend started without Docker.
FROM python:3.14-slim
WORKDIR /app
COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/ .
COPY protodiff/protodiff /opt/protodiff/protodiff
COPY protodiff/corpus /opt/protodiff/corpus
COPY realityreplay/realityreplay /opt/realityreplay/realityreplay
COPY realityreplay/templates /opt/realityreplay/templates
COPY realityreplay/samples /opt/realityreplay/samples
ENV PYTHONPATH=/opt/protodiff:/opt/realityreplay
RUN useradd --create-home labforge && mkdir /data && chown labforge /data
USER labforge
ENV LABFORGE_DATA_DIR=/data HOST=0.0.0.0 PORT=8005 PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 8005
CMD ["python", "main.py"]

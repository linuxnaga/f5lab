# LabForge's backend. Built and started by docker-compose.yml in the folder above, which builds it from
# the repository root so that ProtoDiff (../protodiff) is in the image too: the ProtoDiff tab's probes are
# sent from here. Backend/Dockerfile.dockerignore keeps the build to those two folders.
# Terraform is not in this image, so labs on Proxmox and AWS need the backend started without Docker.
FROM python:3.14-slim
WORKDIR /app
COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/ .
COPY protodiff/protodiff /opt/protodiff/protodiff
COPY protodiff/corpus /opt/protodiff/corpus
ENV PYTHONPATH=/opt/protodiff
RUN useradd --create-home labforge && mkdir /data && chown labforge /data
USER labforge
ENV LABFORGE_DATA_DIR=/data HOST=0.0.0.0 PORT=8005 PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 8005
CMD ["python", "main.py"]

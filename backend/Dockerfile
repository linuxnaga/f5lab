# LabForge's backend. Built and started by docker-compose.yml in the folder above.
# Terraform is not in this image, so labs on Proxmox and AWS need the backend started without Docker.
FROM python:3.14-slim
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd --create-home labforge && mkdir /data && chown labforge /data
USER labforge
ENV LABFORGE_DATA_DIR=/data HOST=0.0.0.0 PORT=8005 PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 8005
CMD ["python", "main.py"]

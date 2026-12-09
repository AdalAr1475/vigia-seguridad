FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
RUN pip install --no-cache-dir onnxruntime==1.23.2 tokenizers==0.22.1
COPY server.py /opt/server.py
ENV OPENBLAS_NUM_THREADS=1
USER 10001:10001
CMD ["python", "/opt/server.py"]

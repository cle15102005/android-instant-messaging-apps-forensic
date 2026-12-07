FROM python:3.11-slim

WORKDIR /workspace

COPY requirements.txt /workspace/requirements.txt
RUN pip install --no-cache-dir -r /workspace/requirements.txt

COPY schemas/ /workspace/schemas/
COPY scripts/ /workspace/scripts/
COPY results/ /workspace/results/

CMD ["sh", "-c", "python scripts/cuong_extraction/whatsapp_reconstruct.py --dump-dir ./dumps/whatsapp --out-dir ./results/reconstruction_logs/whatsapp && python scripts/linh_recovery/sqlite_header_check.py ./dumps/for_linh/msgstore.db"]

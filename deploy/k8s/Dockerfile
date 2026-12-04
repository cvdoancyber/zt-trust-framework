# Ảnh container cho ztagent với backend native (CO-RE): không cần BCC, clang hay kernel headers.
#   docker build -f deploy/k8s/Dockerfile -t <registry>/ztagent:0.3.0 .
# Yêu cầu trên nút: nhân >= 5.8 có BTF (/sys/kernel/btf/vmlinux), cgroup v2.
FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables util-linux \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir pyyaml==6.0.2

COPY agent/ztagent /opt/ztagent/ztagent
COPY agent/config/ztagent.yaml /etc/ztagent/ztagent.yaml
COPY agent/rules/default.yaml /etc/ztagent/rules.d/00-default.yaml

ENV PYTHONPATH=/opt/ztagent \
    PYTHONUNBUFFERED=1

# đối tượng eBPF dựng sẵn phải có trong ảnh (ztagent/bpf/sensors.bpf.o)
RUN test -s /opt/ztagent/ztagent/bpf/sensors.bpf.o \
 && python3 -m ztagent lint-rules -r /etc/ztagent/rules.d

ENTRYPOINT ["python3", "-m", "ztagent"]
CMD ["run", "-c", "/etc/ztagent/ztagent.yaml", "--set", "sensor.backend=native"]

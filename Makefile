# Lệnh tiện ích (chạy từ thư mục gốc dự án)
PY ?= python3

.PHONY: test lint sim demo bench clean install bpf selftest check

test:            ## chạy toàn bộ kiểm thử
	cd agent && $(PY) -m pytest -q tests

lint:            ## kiểm tra cú pháp rule
	cd agent && $(PY) -m ztagent lint-rules -r rules

sim:             ## mô phỏng hành vi mô hình + độ nhạy tham số
	$(PY) experiments/simulation/run_simulation.py --out experiments/simulation/results

demo:            ## replay kịch bản web shell mô phỏng
	cd agent && $(PY) -m ztagent.sim --scenario webshell --out /tmp/zt-demo && \
	$(PY) -m ztagent replay /tmp/zt-demo/webshell.jsonl -c config/ztagent.yaml -r rules \
	    --out /tmp/zt-demo/out --set baseline.learning_hours=1 --tail-minutes 30

bpf:             ## biên dịch sensors.bpf.o (CO-RE) cho backend native - cần clang
	cd agent && $(PY) -m ztagent build-bpf

check:           ## kiểm tra môi trường và thử nạp eBPF qua verifier (root)
	cd agent && sudo $(PY) -m ztagent check --load

selftest:        ## kiểm chứng từng cảm biến eBPF trên nhân thật (root)
	cd agent && sudo $(PY) -m ztagent selftest --out /tmp/zt-selftest.json

bench:           ## biên dịch micro-benchmark
	gcc -O2 -pthread -o experiments/benchmark/bench experiments/benchmark/bench.c

install:         ## cài đặt trên máy thật (cần root)
	sudo ./deploy/install.sh

clean:
	find . -name '__pycache__' -prune -exec rm -rf {} +
	rm -f experiments/benchmark/bench

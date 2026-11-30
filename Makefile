.PHONY: all compile test demo verifier-check reproduce clean

all: compile test

compile:
	mkdir -p build
	python3 -m compiler.cli compile policies/spacecraft_thruster.mtl -o build/

test: compile
	python3 -m oracle.fuzzer --traces 10000 --seed 42
	python3 -m tests.run_traces

demo: compile
	python3 -m testbed.bus_simulator --policy policies/spacecraft_thruster.mtl --frames 500 --inject-faults

verifier-check: compile
	mkdir -p benchmarks/plots
	python3 -m benchmarks.verifier_check

reproduce: compile test verifier-check
	mkdir -p benchmarks/plots
	python3 -m benchmarks.run_benchmarks --output benchmarks/plots/nfm2027_results.json

clean:
	rm -rf build/ benchmarks/plots/*.json benchmarks/plots/*.csv
	find . -type d -name "__pycache__" -prune -exec rm -rf {} +
	find . -type f -name "*.py[cod]" -delete

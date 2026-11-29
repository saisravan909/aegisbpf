.PHONY: all compile test demo reproduce clean

all: compile test

compile:
	mkdir -p build
	python3 -m compiler.cli compile policies/spacecraft_thruster.mtl -o build/

test:
	python3 -m oracle.fuzzer --traces 10000 --seed 42

demo: compile
	python3 testbed/bus_simulator.py --policy policies/spacecraft_thruster.mtl --frames 500 --inject-faults

reproduce: compile test
	mkdir -p benchmarks/plots
	python3 benchmarks/run_benchmarks.py --output benchmarks/plots/nfm2027_results.json

clean:
	rm -rf build/ benchmarks/plots/*.json benchmarks/plots/*.csv __pycache__ */__pycache__

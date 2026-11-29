.PHONY: lint test bench clean

lint:
	ruff check compiler oracle testbed benchmarks

bench:
	python3 benchmarks/run_benchmarks.py

clean:
	rm -rf build dist .pytest_cache .ruff_cache


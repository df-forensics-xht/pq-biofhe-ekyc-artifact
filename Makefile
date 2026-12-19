.PHONY: all data test clean

all: data test

data:
	python scripts/prepare_datasets.py

test:
	python tests/run_eval_and_security.py

clean:
	rm -rf data/*.json results/*.csv src/__pycache__

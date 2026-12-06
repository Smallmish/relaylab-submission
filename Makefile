PYTHON ?= python3

.PHONY: test package smoke experiment

test:
	$(PYTHON) -m unittest -v

package: test
	$(PYTHON) package.py

smoke:
	bash experiment.sh

experiment:
	bash experiment.sh full

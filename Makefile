PYTHON ?= python3
.PHONY: all check test syntax assets package
all: check
check: assets test syntax
assets:
	$(PYTHON) tools/validate_assets.py
test:
	$(PYTHON) -m unittest discover -s tests -v
syntax:
	./run.sh -i ../tests/inventory.syntax --syntax-check
package:
	$(PYTHON) tools/build_release.py

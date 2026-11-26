IMAGE_NAME ?= aruba-central-mcp-monitoring
REGISTRY   ?= ghcr.io/ed6869
VERSION    := $(shell python3 -c "exec(open('version.py').read()); print(__version__)")
MINOR      := $(shell echo $(VERSION) | cut -d. -f1,2)
REVISION   := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
PLATFORMS  ?= linux/amd64,linux/arm64
PY         ?= .venv/bin/python

.PHONY: test audit image test-image publish

test:
	$(PY) -m unittest discover -s tests

audit:
	$(PY) -m pip_audit -r requirements.lock --require-hashes --disable-pip

image:
	docker build --build-arg VERSION=$(VERSION) --build-arg REVISION=$(REVISION) \
		-t $(IMAGE_NAME):$(VERSION) .

test-image: image
	@docker run --rm $(IMAGE_NAME):$(VERSION); test $$? -eq 2 && echo "fail-fast config check OK"

publish:
	docker buildx build --platform $(PLATFORMS) \
		--build-arg VERSION=$(VERSION) --build-arg REVISION=$(REVISION) \
		-t $(REGISTRY)/$(IMAGE_NAME):$(VERSION) \
		-t $(REGISTRY)/$(IMAGE_NAME):$(MINOR) \
		-t $(REGISTRY)/$(IMAGE_NAME):latest \
		--provenance=true --sbom=true --push .

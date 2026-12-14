API_GROUPS ?= v1alpha1
CODE_GENERATOR_VERSION ?= v0.26.0
CONTROLLER_TOOLS_VERSION ?= v0.19.0
GOBIN = $(shell go env GOPATH)/bin
MODULE = openbao-project

.PHONY: deepcopy
deepcopy:
	@echo "+ Generating deepcopy for $(MODULE)/pkg/apis/openbao-project/$(API_GROUPS)"
	@go install k8s.io/code-generator/cmd/deepcopy-gen@$(CODE_GENERATOR_VERSION)
	@$(GOBIN)/deepcopy-gen \
		--input-dirs $(MODULE)/pkg/apis/openbao-project/$(API_GROUPS) \
		--output-file-base zz_generated.deepcopy \
		--trim-path-prefix $(MODULE) \
		--go-header-file hack/boilerplate.go.txt
	@echo "+ Deepcopy generation completed"

.PHONY: crd
crd:
	@echo "+ Generating crd"
	@go install sigs.k8s.io/controller-tools/cmd/controller-gen@$(CONTROLLER_TOOLS_VERSION)
	@$(GOBIN)/controller-gen +crd +paths="./pkg/apis/..." +output:crd:stdout > manifests/crds/$(API_GROUPS).yaml
	@echo "+ Generating crd completed"

# vulnviz developer entry points. See README.md for the full walkthrough.
DATABASE_URL ?= postgres://vulnviz:vulnviz@localhost:5433/vulnviz?sslmode=disable
export DATABASE_URL
TAG ?= dev
KIND_CLUSTER ?= vulnviz

.PHONY: build test run-api run-web db-up db-down ingest-all ingest-cve ingest-kev ingest-advisories ingest-sync ingest-fix-dates ingest-fixtimes ingest-triage ingest-lifecycle aggregate images kind-up kind-load kind-deploy kind-bootstrap kind-down manifests

build:            ## Build the Go binaries into bin/
	go build -o bin/api ./cmd/api
	go build -o bin/ingest ./cmd/ingest

test: web/node_modules/.package-lock.json ## Unit tests and type-check the frontend
	go test ./...
	go vet ./...
	cd web && npm run typecheck

# The frontend toolchain, installed from the lockfile on a fresh checkout and
# again whenever the lockfile changes (npm rewrites node_modules/.package-lock.json
# on every install). The type-check must use the project's own TypeScript: with
# nothing installed, `npx tsc` fetches the unrelated, deprecated "tsc" package
# from the registry and fails.
web/node_modules/.package-lock.json: web/package-lock.json
	cd web && npm ci --no-audit --no-fund

db-up:            ## Start a local PostgreSQL (Chainguard image) on :5433
	docker run -d --name vulnviz-pg -e POSTGRES_PASSWORD=vulnviz -e POSTGRES_USER=vulnviz -e POSTGRES_DB=vulnviz \
	  --shm-size=1g \
	  -p 5433:5432 -v vulnviz-pgdata:/var/lib/postgresql/data cgr.dev/chainguard/postgres:latest \
	  -c shared_buffers=1GB -c work_mem=256MB -c maintenance_work_mem=512MB -c max_wal_size=4GB

db-down:          ## Stop and remove the local PostgreSQL container (data volume is kept)
	docker rm -f vulnviz-pg

run-api: build    ## Run the API on :8080 against DATABASE_URL
	./bin/api

run-web:          ## Run the Vite dev server on :5173 (proxies /api to :8080)
	cd web && npm install && npm run dev

ingest-all: build ## Full load: CVE list, every enabled distro, then aggregate
	./bin/ingest all

ingest-cve: build
	./bin/ingest cve

ingest-kev: build ## Load CISA's catalog of Known Exploited Vulnerabilities (no rebuild needed)
	./bin/ingest kev

ingest-advisories: build
	./bin/ingest advisories $(DISTROS)

ingest-sync: build
	./bin/ingest sync $(DISTROS)

ingest-fix-dates: build ## Date fixes that have no advisory (distros with a fix_dates source)
	./bin/ingest fix-dates $(DISTROS)

ingest-fixtimes: build ## Derive fix times a feed does not publish (distros with a fix_times source; needs git)
	./bin/ingest fixtimes $(DISTROS)

ingest-triage: build ## Load the tracker's status of unfixed CVEs (distros with a triage source)
	./bin/ingest triage $(DISTROS)

ingest-lifecycle: build ## Say whether upstream still maintains each package's version (distros with a lifecycle source)
	./bin/ingest lifecycle $(DISTROS)

aggregate: build  ## Rebuild derived tables only
	./bin/ingest aggregate

images:           ## Build the three container images (tag: $(TAG))
	docker build -f build/Dockerfile.api     -t vulnviz-api:$(TAG) .
	docker build -f build/Dockerfile.ingest  -t vulnviz-ingest:$(TAG) .
	docker build -f build/Dockerfile.web     -t vulnviz-web:$(TAG) .

deploy/k8s/base/sources.yaml: configs/sources.yaml  ## kustomize can only read files under its own directory
	cp configs/sources.yaml deploy/k8s/base/sources.yaml

manifests: deploy/k8s/base/sources.yaml ## Render the kind overlay to stdout
	kubectl kustomize deploy/k8s/overlays/kind

kind-up:          ## Create a local kind cluster with port 30080 mapped to localhost:8000
	kind create cluster --name $(KIND_CLUSTER) --config hack/kind.yaml

kind-load: images ## Load locally built images into kind
	kind load docker-image vulnviz-api:$(TAG) vulnviz-ingest:$(TAG) vulnviz-web:$(TAG) --name $(KIND_CLUSTER)

kind-deploy: deploy/k8s/base/sources.yaml ## Apply the kind overlay (db, api, web, cronjobs; bootstrap job starts the full load)
	kubectl apply -k deploy/k8s/overlays/kind
	kubectl -n vulnviz rollout status statefulset/vulnviz-db --timeout=180s
	kubectl -n vulnviz rollout status deployment/vulnviz-api --timeout=180s
	kubectl -n vulnviz rollout status deployment/vulnviz-web --timeout=180s
	@echo "Open http://localhost:8000 once the bootstrap job has finished: kubectl -n vulnviz logs -f job/vulnviz-ingest-bootstrap"

kind-down:
	kind delete cluster --name $(KIND_CLUSTER)

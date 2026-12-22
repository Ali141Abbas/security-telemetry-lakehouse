# Shortcuts for the common workflow. Each target is a single plain command,
# so everything also works without make (see README).
.PHONY: install db roles download bronze build test audit dashboard all

install:      ## Install Python dependencies
	pip install -r requirements.txt

db:           ## Start the local PostgreSQL container
	docker compose up -d --wait

roles:        ## Create least-privilege roles (run once, as an admin user; see SECURITY.md)
	psql -v pipeline_user=lakehouse -v dashboard_password="$$DASHBOARD_PGPASSWORD" -f sql/admin/roles.sql

audit:        ## Check dependencies for known vulnerabilities
	pip-audit -r requirements.txt --strict --ignore-vuln GHSA-rr9w-vmjp-9cg9   # accepted risks: SECURITY.md

download:     ## Fetch the OTRF datasets listed in config/datasets.yaml
	python -m ingestion.download

bronze:       ## Load raw events and metadata into the bronze schema
	python -m ingestion.load_bronze

build:        ## Build silver and gold from the numbered SQL files
	python -m pipeline.run_sql

test:         ## Run loader and data-quality tests
	python -m pytest -v

dashboard:    ## Launch the Streamlit SOC dashboard
	streamlit run dashboard/app.py

all:          ## Rebuild everything from scratch, then run the tests
	python -m pipeline.run_all

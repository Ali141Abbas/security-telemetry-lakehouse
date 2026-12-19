# Shortcuts for the common workflow. Each target is a single plain command,
# so everything also works without make (see README).
.PHONY: install db download bronze build test dashboard all

install:      ## Install Python dependencies
	pip install -r requirements.txt

db:           ## Start the local PostgreSQL container
	docker compose up -d --wait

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

all: download bronze build test   ## Rebuild everything from scratch

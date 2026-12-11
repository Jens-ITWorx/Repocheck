.PHONY: dev down api-test api-lint api-typecheck integration-test evidence-test-services evidence-test-down web-install web-test web-typecheck web-build validate

dev:
	docker compose up --build

down:
	docker compose down

api-test:
	python -m pytest apps/api/tests

api-lint:
	python -m ruff check --config ruff.toml apps/api apps/lab_executor services/worker scripts/validate.py
	python -m ruff format --check --config ruff.toml apps/api apps/lab_executor services/worker scripts/validate.py

api-typecheck:
	python -m mypy --config-file mypy.ini apps/api/src/repocheck_api apps/api/tests apps/lab_executor/src/repocheck_lab_executor services/worker/src/repocheck_worker scripts/validate.py

integration-test:
	REPOCHECK_TEST_SERVICES=1 REPOCHECK_TEST_DATABASE_URL=postgresql+psycopg://vulnweave_test:vulnweave-test-only@127.0.0.1:15432/vulnweave_test REPOCHECK_TEST_S3_ENDPOINT=http://127.0.0.1:19000 REPOCHECK_TEST_S3_BUCKET=vulnweave-evidence-test REPOCHECK_TEST_S3_ACCESS_KEY=vulnweave-test REPOCHECK_TEST_S3_SECRET_KEY=vulnweave-test-only-secret REPOCHECK_TEST_S3_REGION=us-east-1 REPOCHECK_TEST_REDIS_URL=redis://127.0.0.1:16379/0 python scripts/validate.py test

evidence-test-services:
	POSTGRES_DB=vulnweave_test POSTGRES_USER=vulnweave_test POSTGRES_PASSWORD=vulnweave-test-only POSTGRES_PORT=15432 REDIS_PORT=16379 MINIO_ROOT_USER=vulnweave-test MINIO_ROOT_PASSWORD=vulnweave-test-only-secret MINIO_API_PORT=19000 MINIO_CONSOLE_PORT=19001 REPOCHECK_S3_BUCKET=vulnweave-evidence-test docker compose -p vulnweave-evidence-test up -d --wait postgres minio redis
	POSTGRES_DB=vulnweave_test POSTGRES_USER=vulnweave_test POSTGRES_PASSWORD=vulnweave-test-only POSTGRES_PORT=15432 MINIO_ROOT_USER=vulnweave-test MINIO_ROOT_PASSWORD=vulnweave-test-only-secret MINIO_API_PORT=19000 MINIO_CONSOLE_PORT=19001 REPOCHECK_S3_BUCKET=vulnweave-evidence-test docker compose -p vulnweave-evidence-test run --rm minio-init

evidence-test-down:
	docker compose -p vulnweave-evidence-test down --volumes --remove-orphans

web-install:
	npm ci

web-typecheck:
	npm run web:typecheck

web-test:
	npm run web:test

web-build:
	npm run web:build

validate: api-test api-lint api-typecheck web-test web-typecheck web-build

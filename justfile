set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

test:
    uv run pytest -v

build:
    uv build --clear

check-loc:
    @for f in src/mcp_taint_lock/*.py tests/*.py; do \
        lines=$(wc -l < "$f"); \
        echo "$lines $f"; \
        if [ "$lines" -gt 300 ]; then echo "FAIL: $f exceeds 300 LOC"; exit 1; fi; \
    done
    @if grep -rn "SEMPIPE_OFFLINE" src/; then echo "FAIL: SEMPIPE_OFFLINE found in src/"; exit 1; fi

gate: check-loc build test

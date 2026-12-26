# Task runner for goose-path

set windows-shell := ["powershell.exe", "-NoLogo", "-ExecutionPolicy", "Bypass", "-Command"]

default:
    @just --list --unsorted

# Regenerate docs/internals.md from source logbook annotations
logbook:
    python tools/logbook.py

# Validate source logbook tags and verify docs/internals.md matches generated output
logbook-check:
    python tools/logbook.py --check

# Format all Goose source files in place
fmt:
    goose format .

# Verify Goose source formatting without modifying files
fmt-check:
    goose format --check .

# Check SPDX Apache-2.0 license headers
license-check:
    python tools/licensing.py --check

# Apply missing SPDX Apache-2.0 license headers
license-fix:
    python tools/licensing.py --fix

# Check logbook, Goose formatting, SPDX headers, and Python tooling
lint: logbook-check fmt-check license-check
    python -c "import shutil, subprocess, sys; r = shutil.which('ruff'); sys.exit(subprocess.call([r, 'check', 'tools/']) if r else 0)"

# Typecheck package, example, and tests with stack and BCE diagnostics
check: lint
    goose check --stacks --stats --bce-lines goose_path.goose
    goose check --stacks --bce-lines examples/hello_path.goose
    goose-lit check .

# Run full LIT suite and G-CRAP complexity gate
test: check
    goose-lit tests
    goose-lit gate . 25
    goose-lit crap . --threshold 25.0

# Run static G-CRAP complexity radar
crap target="." threshold="25.0":
    goose-lit crap "{{ target }}" --threshold {{ threshold }}

# Run compiled -O2 path microbenchmark suite
[unix]
bench:
    mkdir -p bin
    goose build -O2 -o bin/bench_path bench/bench_path.goose
    ./bin/bench_path

[windows]
bench:
    New-Item -ItemType Directory -Force bin | Out-Null; goose build -O2 -o bin/bench_path.exe bench/bench_path.goose; ./bin/bench_path.exe

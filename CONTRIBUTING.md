# Contributing to UAG Platform

Thank you for your interest in contributing to the **Universal AI Governance (UAG Platform)** and the **UAG-Core Protocol**.

## Code of Conduct

All contributors and maintainers are expected to abide by the [Code of Conduct](CODE_OF_CONDUCT.md).

## Licensing & Contributions

This project is licensed under the [Apache License, Version 2.0](LICENSE). By submitting a pull request or other contribution, you agree that your contributions will be licensed under the Apache License, Version 2.0 (per Section 5 of the license) and covered by the attribution in [NOTICE](NOTICE).

We encourage signing off commits using the Developer Certificate of Origin (`git commit -s`) to add a `Signed-off-by` line.

## Local Development Setup

### Linux / macOS (`bash`)

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

### Windows (`PowerShell`)

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

## Pull Request Workflow

1. Fork the repository and create a feature or bugfix branch from `main`.
2. Keep changes focused and preserve existing security boundaries (especially Layer 4/Layer 5 separation of duties, fail-closed policy evaluation, and `<UNTRUSTED_DATA>` tainting).
3. Add or update unit/integration tests under `tests/` for any behavioral change.
4. If you modify UAG-Core Pydantic models (`src/uag/core/`) or FastAPI service routes (`src/uag/api/`, `src/uag/services/`, `src/uag/connectors/otel.py`), regenerate the canonical schemas and OpenAPI specs:
   ```bash
   uag export-schemas --out-dir schemas/uag-core-v0.5
   uag export-openapi --out-dir schemas/openapi-v0.5
   ```
5. Run the full verification checklist before opening a pull request.

## Pre-PR Verification Checklist

```bash
pytest -v
uag benchmark
uag benchmark --adversarial
```

- All tests in `pytest -v` must pass.
- Both `uag benchmark` (`S01`–`S10`) and `uag benchmark --adversarial` (`A01`–`A11`) must pass.
- Any schema/OpenAPI changes must match `uag export-schemas` and `uag export-openapi` output with zero drift.

## Key References

- [UAG-Core Protocol Specification](docs/UAG_CORE_PROTOCOL.md)
- [Architecture Specification](docs/ARCHITECTURE.md)
- [Security & Threat Model](docs/SECURITY_MODEL.md)
- [Security Vulnerability Reporting](SECURITY.md)

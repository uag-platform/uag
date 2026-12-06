## Summary

<!-- Describe what this pull request changes and why. -->

## Related Issue

<!-- Link any related issue, e.g., Fixes #123 -->

## Checklist

- [ ] Tests pass (`pytest -v`)
- [ ] Banking and adversarial benchmarks pass (`uag benchmark` and `uag benchmark --adversarial`)
- [ ] If UAG-Core models or FastAPI routes changed, schemas/OpenAPI specs were regenerated (`uag export-schemas`, `uag export-openapi`)
- [ ] Layer 4/5 separation of duties, fail-closed evaluation, and `<UNTRUSTED_DATA>` boundaries are preserved
- [ ] Contributions are made under the [Apache License, Version 2.0](LICENSE)

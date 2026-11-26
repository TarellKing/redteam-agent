## Summary

<!-- What does this PR change and why? -->

## Related issue

<!-- e.g. Closes #123 -->

## Type of change

- [ ] Bug fix
- [ ] New tool / capability
- [ ] Documentation
- [ ] Refactor / maintenance
- [ ] Other:

## How was this tested?

<!-- Commands run, lab setup, results. Redact any real targets. -->

## Checklist

- [ ] I have read [CONTRIBUTING.md](../CONTRIBUTING.md) and the
      [Authorized Use / Legal](../README.md#authorized-use--legal) section.
- [ ] `ruff check .` passes.
- [ ] The package still imports: `python -c "import redteam_agent"`.
- [ ] Any new tool that touches a network target routes through
      `runner.run(...)` with `target=` and is registered in `tools/__init__.py`.
- [ ] No secrets, credentials, or `engagements/` output are included in this PR.
- [ ] Documentation (`README.md` / `.env.example`) updated where relevant.

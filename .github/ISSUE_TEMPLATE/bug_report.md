---
name: Bug report
about: Report a problem with the agent, a tool wrapper, or the scope guard
title: "[Bug] "
labels: bug
assignees: ''
---

<!--
Only report issues for testing you are authorized to perform. Do NOT paste
findings, credentials, or output from any engagement against a system you do
not own or have written permission to test.
-->

## Describe the bug
A clear and concise description of what the bug is.

## To reproduce
Steps to reproduce the behavior:
1. Command / prompt given to the agent: `...`
2. Scope config / env relevant to the issue
3. See error

## Expected behavior
What you expected to happen.

## Actual behavior / logs
Paste the relevant output. **Redact** any targets, hostnames, IPs, keys, or
sensitive data.

```
<logs here>
```

## Environment
- Running via: [ ] Docker compose  [ ] local package
- Host OS:
- Model id (`MODEL_ID`):
- `REDTEAM_ENFORCE_SCOPE`: true / false
- Agent version (`python -c "import redteam_agent; print(redteam_agent.__version__)"`):

## Additional context
Anything else that would help diagnose the issue.

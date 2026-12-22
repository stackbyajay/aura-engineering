# CI notes

GitHub Actions workflow is not yet in the repo: the automation token
lacks the `workflow` scope, so `.github/workflows/` cannot be pushed
from here. Add it once via the GitHub UI (Actions → New workflow),
or push with a token that has workflow scope.

Intended workflow (`.github/workflows/ci.yml`):

```yaml
name: ci
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: PYTHONPATH=src python3 -m unittest discover -s tests -v
      - run: PYTHONPATH=src python3 -m aura doctor
      - run: docker build -t aura-engineering .
```

Until CI lands, run the same commands locally before every tag;
results are recorded in CHANGELOG/PROJECT_STATUS. CI status: NOT TESTED.

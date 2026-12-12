# Python Rekor Monitor Template

[![CI](https://github.com/zyanTheKid/NYU-SSCS/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/zyanTheKid/NYU-SSCS/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/zyanTheKid/NYU-SSCS/badge)](https://scorecard.dev/viewer/?uri=github.com/zyanTheKid/NYU-SSCS)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18036/badge)](https://www.bestpractices.dev/projects/18036)

Template code for NYU CS-GY 9223 Software Supply Chain Security.

A command-line tool that verifies entries in the [Sigstore Rekor](https://docs.sigstore.dev/logging/overview/) transparency log. It can:

- fetch the latest signed checkpoint from the public Rekor instance,
- verify an artifact's signature and its **inclusion proof** in the log,
- verify **consistency** between an older checkpoint and the latest one.

## Installation

### From PyPI

```bash
pip install rekor-monitor-app7633
```

### From source

Requirements: Python 3.10+, [Poetry](https://python-poetry.org/).

```bash
git clone https://github.com/zyanTheKid/NYU-SSCS.git
cd NYU-SSCS
pipx install poetry
poetry install
```

## Usage

### Installed from PyPI

```bash
# Print the latest checkpoint
rekor-monitor -c

# Verify an artifact's signature and inclusion in the log
rekor-monitor --inclusion <log_index> --artifact <artifact_file>

# Verify consistency of an older checkpoint with the latest
rekor-monitor --consistency --tree-id <id> --tree-size <size> --root-hash <hash>

# Add -d to any command for debug output
```

### From source

```bash
# Print the latest checkpoint
poetry run python main.py -c

# Verify an artifact's signature and inclusion in the log
poetry run python main.py --inclusion <log_index> --artifact artifact.md

# Verify consistency of an older checkpoint with the latest
poetry run python main.py --consistency --tree-id <id> --tree-size <size> --root-hash <hash>

# Add -d to any command for debug output
```

## Development

```bash
poetry install                      # installs dev tools too
pre-commit install                  # enables the trufflehog secret scan on commit

poetry run ruff format .            # format
poetry run ruff check .             # lint
poetry run mypy                     # type check
poetry run bandit -c pyproject.toml -r .   # security scan
poetry run pytest                   # tests + coverage report
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## License

MIT. See [LICENSE](LICENSE).
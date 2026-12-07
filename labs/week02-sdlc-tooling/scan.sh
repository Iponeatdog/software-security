
#!/usr/bin/env bash
# Run SAST + secret scanning on ./vulnerable-repo using Docker.
set -e

# Prevent Git Bash from converting Docker's Linux paths.
export MSYS_NO_PATHCONV=1

TARGET="${1:-./vulnerable-repo}"
PROJECT_PATH="$(cd "$TARGET" && pwd -W)"

echo "==> Semgrep (SAST)"
docker run --rm \
  -v "${PROJECT_PATH}:/src" \
  semgrep/semgrep \
  semgrep --config p/default --config p/owasp-top-ten /src || true

echo
echo "==> Gitleaks (secret scanning)"
docker run --rm \
  -v "${PROJECT_PATH}:/repo" \
  zricethezav/gitleaks:latest \
  detect --no-git -s /repo -v || true

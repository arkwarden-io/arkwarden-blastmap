#!/usr/bin/env sh
# Regenerates the raw SARIF under examples/checkout-platform/sarif, then the
# example document and map. Needs semgrep, trivy and checkov on PATH.
set -eu
cd "$(dirname "$0")/../examples/checkout-platform"
semgrep scan --config ../../rules/blastmap.yml --metrics=off --dataflow-traces --sarif --output sarif/semgrep.sarif .
trivy fs --quiet --scanners vuln,misconfig,secret --format sarif --output sarif/trivy.sarif .
# Trivy records the absolute scan path; keep the local layout out of the repo.
sed -i -E 's#("uri": *)"file:///[^"]*"#\1"file:///scan/"#' sarif/trivy.sarif
checkov -d terraform --framework terraform --quiet --compact -o sarif --output-file-path sarif
mv sarif/results_sarif.sarif sarif/checkov.sarif
cd ../..
npm run example

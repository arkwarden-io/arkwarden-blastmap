#!/usr/bin/env sh
# Recreates the "before" side of the example comparison: the checkout app
# before a change that made the database private and added invoice callbacks.
# Every edit replaces a line rather than adding or removing one, so the base
# findings still bind against the current files.
set -eu
here="$(cd "$(dirname "$0")/.." && pwd)"
# Semgrep prefixes local rule ids with the config's path, so keep the same
# "../rules" layout as scripts/scan.sh to get matching ids.
root="$(mktemp -d)"
work="$root/app"
mkdir -p "$work" "$root/rules"
cp -R "$here/examples/checkout-platform/." "$work/"
cp "$here/rules/blastmap.yml" "$root/rules/"
cd "$work"
sed -i 's/^  allocated_storage   = 20$/  publicly_accessible = true/' terraform/main.tf
sed -i 's/^requests==2.19.1$/# requests is not used yet/' worker/requirements.txt
sed -i 's/^import requests$/import logging/' worker/invoice_worker.py
sed -i 's/^    requests.post(job\["callbackUrl"\], json={"orderId": job\["orderId"\]})$/    logging.info("rendered %s", job["orderId"])/' worker/invoice_worker.py
out="$here/examples/checkout-platform/sarif-base"
mkdir -p "$out"
semgrep scan --config ../rules/blastmap.yml --metrics=off --dataflow-traces --sarif --output "$out/semgrep.sarif" .
trivy fs --quiet --scanners vuln,misconfig,secret --format sarif --output "$out/trivy.sarif" .
# Trivy records the absolute scan path; keep the local layout out of the repo.
sed -i -E 's#("uri": *)"file:///[^"]*"#\1"file:///scan/"#' "$out/trivy.sarif"
checkov -d terraform --framework terraform --quiet --compact -o sarif --output-file-path "$out"
mv "$out/results_sarif.sarif" "$out/checkov.sarif"
rm -rf "$root"

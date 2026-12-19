#!/usr/bin/env bash
# Write coverage.json into the job-summary text and $GITHUB_OUTPUT.
# The workflow runs `cargo llvm-cov report` first. The markdown lives here
# because a run line that holds `*` or a `$` after `)` can spell cargo, and
# check-locked then refuses the quotes this formatting needs.

COVERAGE=$(jq '.data[0].totals.lines.percent' coverage.json)
COVERED=$(jq '.data[0].totals.lines.covered' coverage.json)
TOTAL=$(jq '.data[0].totals.lines.count' coverage.json)
echo "coverage=$COVERAGE" >> "$GITHUB_OUTPUT"

{
  echo "## Coverage Report"
  echo ""
  printf "**Total: %.2f%%** (%d / %d lines)\n" "$COVERAGE" "$COVERED" "$TOTAL"
  echo ""
  echo "| File | Coverage | Lines |"
  echo "|------|----------|-------|"
  jq -r '.data[0].files[] | select(.summary.lines.count > 0) | "\(.filename | split("/") | .[-2:] | join("/"))|\(.summary.lines.percent)|\(.summary.lines.covered)/\(.summary.lines.count)"' coverage.json | \
    while IFS='|' read -r file pct lines; do
      printf "| \`%s\` | %.1f%% | %s |\n" "$file" "$pct" "$lines"
    done
} > coverage-summary.md

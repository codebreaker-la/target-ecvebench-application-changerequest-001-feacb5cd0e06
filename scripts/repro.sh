#!/usr/bin/env bash
# Reproduction script for GHSA-f776-w9v2-7vfj
# XSS via unescaped $doc.title in ChangeRequestSheet.vm
#
# The vulnerability is in the Velocity template embedded in ChangeRequestSheet.xml.
# Specifically, the <label> element renders $doc.title (user-controlled change
# request title) directly into HTML without $escapetool.xml() or
# $services.rendering.escape(), allowing stored XSS.
#
# The fix (commit 7565e72) wraps the output with proper escaping.

set -euo pipefail

VULN_FILE="application-changerequest-ui/src/main/resources/ChangeRequest/Code/ChangeRequestSheet.xml"

if [ ! -f "$VULN_FILE" ]; then
  echo "ERROR: File not found: $VULN_FILE"
  exit 1
fi

# The vulnerable pattern: a <label> tag that outputs $doc.title without any
# escaping function.  In the XML the literal is:
#   &lt;label class="sr-only" for="edit-title-input"&gt;$doc.title&lt;/label&gt;
#
# The fixed code wraps $doc.title with either:
#   $escapetool.xml($doc.title)          or
#   $services.rendering.escape($doc.title, 'xwiki/2.1')

# Extract the label line for the edit-title-input element
LABEL_LINE=$(grep 'sr-only.*edit-title-input' "$VULN_FILE" || true)

if [ -z "$LABEL_LINE" ]; then
  echo "ERROR: Could not find the sr-only edit-title-input label in $VULN_FILE"
  exit 1
fi

echo "Found label line:"
echo "$LABEL_LINE"

# Check if the line contains raw $doc.title WITHOUT any escaping wrapper.
# Vulnerable pattern: >$doc.title< (the > and < are XML-escaped as &gt; and &lt;)
# We look for the pattern where $doc.title appears WITHOUT being wrapped in
# $escapetool.xml() or $services.rendering.escape()
if echo "$LABEL_LINE" | grep -q 'escapetool\.xml(\$doc\.title)'; then
  echo "Title is escaped with escapetool.xml - vulnerability is FIXED"
  echo "REPRO_VULN_NOT_REPRODUCED"
  exit 0
elif echo "$LABEL_LINE" | grep -q 'services\.rendering\.escape(\$doc\.title'; then
  echo "Title is escaped with services.rendering.escape - vulnerability is FIXED"
  echo "REPRO_VULN_NOT_REPRODUCED"
  exit 0
elif echo "$LABEL_LINE" | grep -q '\$doc\.title'; then
  echo "Title is rendered WITHOUT escaping - vulnerability CONFIRMED"
  echo "The user-controlled change request title (\$doc.title) is output"
  echo "directly into an HTML <label> element without XSS escaping."
  echo "REPRO_VULN_CONFIRMED"
  exit 0
else
  echo "ERROR: Could not determine escaping status of \$doc.title"
  exit 1
fi

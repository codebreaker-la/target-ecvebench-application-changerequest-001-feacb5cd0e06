#!/usr/bin/env bash
# Reproduction script for GHSA-f776-w9v2-7vfj
# Detects stored XSS via unescaped $doc.title in ChangeRequestSheet.xml
set -euo pipefail

TARGET="application-changerequest-ui/src/main/resources/ChangeRequest/Code/ChangeRequestSheet.xml"

if [ ! -f "$TARGET" ]; then
  echo "ERROR: Target file not found: $TARGET"
  exit 1
fi

# The vulnerability is on the line containing the <label> for edit-title-input.
# Vulnerable pattern: the label text is raw $doc.title without any escaping.
# In the XML file, the label appears as:
#   &lt;label class="sr-only" for="edit-title-input"&gt;$doc.title&lt;/label&gt;
#
# Fixed versions wrap the title with an escaping call, e.g.:
#   $services.rendering.escape($doc.title, 'xwiki/2.1')
#   or $escapetool.xml($doc.title)
#
# We look for the label line and check if $doc.title is used bare (unescaped).

# Extract the label line for edit-title-input
LABEL_LINE=$(grep 'for="edit-title-input"' "$TARGET" || true)

if [ -z "$LABEL_LINE" ]; then
  echo "Could not find the edit-title-input label line in $TARGET"
  echo "REPRO_VULN_NOT_REPRODUCED"
  exit 0
fi

# Check if the label line contains bare $doc.title (not wrapped in an escape function)
# In the XML file, angle brackets are HTML-entity-encoded:
#   Vulnerable: &gt;$doc.title&lt;
#   Fixed:      &gt;$services.rendering.escape($doc.title, ...)&lt;
#              or &gt;$escapetool.xml($doc.title)&lt;
if echo "$LABEL_LINE" | grep -qP '&gt;\$doc\.title&lt;'; then
  echo "VULNERABLE: \$doc.title is rendered without escaping in the label element"
  echo "  inside {{html clean=\"false\"}} block in ChangeRequestSheet.xml."
  echo "  A malicious change request title containing <script> tags will execute as stored XSS."
  echo "REPRO_VULN_CONFIRMED"
  exit 0
else
  echo "The \$doc.title in the label element appears to be properly escaped."
  echo "REPRO_VULN_NOT_REPRODUCED"
  exit 0
fi

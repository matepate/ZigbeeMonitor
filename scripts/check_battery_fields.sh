#!/usr/bin/env bash
# Safe local field inventory: no packets, keys or application payloads printed.
set -euo pipefail
T="${TSHARK:-tshark}"
command -v "$T" >/dev/null || { echo "Install TShark or set TSHARK to its path." >&2; exit 1; }
"$T" --version | head -n 1
"$T" -G fields | awk -F '\t' '$1=="F" && ($3 ~ /^zbee_zcl_general\.power_config\.attr\.batt_/ || $3 ~ /^zbee_zcl_ias\.zone\.(status|attr_id|cmd\.srv_tx\.id)/ || $3 ~ /^zbee_zcl\.attr\.(id|ostr|str|struct\.elements_num|bytes|uint16|data\.type|status)$/ || $3 ~ /^zbee_nwk\.src64$/ || $3 ~ /^zbee_zcl\.(type|dir|cmd\.id|cs\.cmd\.id)$/ || $3=="data.data") {print $3 "\t" $4}'

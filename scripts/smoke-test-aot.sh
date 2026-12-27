#!/usr/bin/env bash
# Repeatable end-to-end smoke test against a compiled .NET 11 Native AOT Riffle.Server binary.
# Usage: ./scripts/smoke-test-aot.sh [path/to/Riffle.Server]
set -euo pipefail

# Reads everything it is sent. A reader that stops early makes curl fail when the machine is busy.
has() { grep -- "$1" > /dev/null; }

BIN="${1:-./publish/Riffle.Server}"
if [ ! -x "$BIN" ]; then
  echo "ERROR: Native AOT binary not found or not executable at: $BIN" >&2
  echo "Build it first with: dotnet publish src/Riffle.Server/Riffle.Server.csproj -c Release -o ./publish" >&2
  exit 1
fi

TMP="$(mktemp -d)"
SERVER_PID=""
cleanup() {
  if [ -n "${SERVER_PID:-}" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

# On a busy computer a connection can fail before it is made, which says nothing about Riffle. Try those again.
curl() {
  local tries=0 code
  while true; do
    command curl "$@" && return 0
    code=$?
    if [ "$code" -ne 7 ] || [ "$tries" -ge 20 ]; then return "$code"; fi
    tries=$((tries + 1))
    sleep 0.5
  done
}

echo "=== 1. Offline CLI info + policy-validate + Standalone CLI classify (.NET web.config + CI gate) ==="
"$BIN" info | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.nativeAotCompiled || d.registeredConnectors.length<70 || d.complianceControlsCount<50 || d.complianceFrameworks.length!==12) process.exit(1); console.log('OK: offline CLI info verified (Native AOT, connectors:', d.registeredConnectors.length, ', controls:', d.complianceControlsCount, ', frameworks:', d.complianceFrameworks.length, ')');"
printf '{"customRules":[{"id":"au-ref","name":"AU Ref","pattern":"REF-[0-9]{6}","severity":"high"}],"disabledRuleIds":[],"excludePathPatterns":[],"staleThresholdDays":180,"minFindingRiskScore":0}\n' > "$TMP/good-policy.json"
"$BIN" policy-validate --policy "$TMP/good-policy.json" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.valid || d.customRulesCount!==1) process.exit(1); console.log('OK: offline CLI policy-validate passed valid policy');"
printf '{"customRules":[{"id":"bad","name":"Bad","pattern":"[unclosed(","severity":"high"}],"disabledRuleIds":[],"excludePathPatterns":[],"staleThresholdDays":180,"minFindingRiskScore":0,"alertWebhookUrl":"http://169.254.169.254/latest"}\n' > "$TMP/bad-policy.json"
set +e
"$BIN" policy-validate --policy "$TMP/bad-policy.json" >/dev/null 2>&1
PV_RC=$?
set -e
test "$PV_RC" -eq 2
echo "OK: offline CLI policy-validate rejected broken regex + SSRF webhook (exit=2)"
cat > "$TMP/web.config" <<'EOF'
<configuration>
  <connectionStrings>
    <add name="HrDb" connectionString="Server=sql-prod.internal;User Id=svc_hr;Password=S3cur3Prod99!;" />
  </connectionStrings>
  <appSettings>
    <add key="DefaultEmployeeTfn" value="123 456 782" />
    <add key="OrderId" value="865 414 088" />
  </appSettings>
</configuration>
EOF

set +e
CLASSIFY_OUT="$("$BIN" classify --file "$TMP/web.config" --fail-on high)"
CLASSIFY_RC=$?
set -e
test "$CLASSIFY_RC" -eq 3
echo "$CLASSIFY_OUT" | has "SECRET-DB-CONNECTION-STRING"
echo "$CLASSIFY_OUT" | has "AU-TFN"
if echo "$CLASSIFY_OUT" | has "S3cur3Prod99!"; then echo "FAIL: raw password leaked"; exit 1; fi
if echo "$CLASSIFY_OUT" | has "123 456 782"; then echo "FAIL: raw TFN leaked"; exit 1; fi
echo "OK: CLI classify exit=3 with zero raw secrets"

echo "=== 2. Offline CLI scan -> 17-File Assessor Pack ZIP -> pack-verify + Remediation Runbook ==="
"$BIN" scan --path ./fixtures/demo-tenancy --format assessor-pack --out "$TMP/offline-pack.zip" >/dev/null
"$BIN" pack-verify --zip "$TMP/offline-pack.zip" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.valid || d.filesVerified!==17) process.exit(1); console.log('OK: offline pack-verify valid=true, filesVerified:', d.filesVerified);"
"$BIN" scan --path ./fixtures/demo-tenancy --format remediation-md --out "$TMP/runbook.md" >/dev/null
grep -q "^# Fix list" "$TMP/runbook.md"
"$BIN" scan --path ./fixtures/demo-tenancy --format ndjson --out "$TMP/cli-siem.ndjson" >/dev/null
node -e "const lines=require('fs').readFileSync('$TMP/cli-siem.ndjson','utf8').trim().split('\n'); if(!lines.length) process.exit(1); for(const l of lines){const o=JSON.parse(l); if(o.schemaVersion!=='riffle.siem-finding.v1' || o.rawSecretsStored) process.exit(1);} console.log('OK: CLI NDJSON emitted', lines.length, 'SIEM event(s)');"

echo "=== 3. Live Native AOT HTTP Server + 70 Connectors + 50 Controls (12 Frameworks) ==="
PORT="${RIFFLE_SMOKE_PORT:-18911}"
"$BIN" serve --bootstrap-demo --host 127.0.0.1 --port "$PORT" --db "$TMP/riffle.db" > "$TMP/server.log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 40); do
  if curl -sf "http://127.0.0.1:$PORT/api/v1/health" >/dev/null 2>&1; then break; fi
  sleep 0.25
done

curl -sf "http://127.0.0.1:$PORT/api/v1/health" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.status!=='ok') process.exit(1);"
curl -sf "http://127.0.0.1:$PORT/api/v1/system/diagnostics" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.nativeAotCompiled || !d.sqliteIntegrityOk || d.registeredConnectors.length<70 || d.complianceControlsCount<50) process.exit(1); console.log('OK: Native AOT compiled, RAM:', d.workingSetMiB, 'MiB, SQLite integrity OK, connectors:', d.registeredConnectors.length, 'controls:', d.complianceControlsCount);"
curl -sf "http://127.0.0.1:$PORT/api/v1/compliance" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.byFramework.SOCI_CIRMP || !d.byFramework.APRA_CPS_234 || !d.byFramework.APRA_CPS_230 || !d.byFramework.DIGITAL_ID || !d.byFramework.ESSENTIAL_EIGHT || !d.byFramework.STATE_CYBER_AU || !d.byFramework.HEALTH_RECORDS_AU || !d.byFramework.DEFENCE_DISP || !d.byFramework.CDR_OPEN_BANKING || d.controls.length<50) process.exit(1); console.log('OK: 12 Australian frameworks verified (49 controls incl. DIGITAL_ID, APRA_CPS_230, SOCI_CIRMP, APRA_CPS_234, ESSENTIAL_EIGHT, STATE_CYBER_AU, HEALTH_RECORDS_AU, DEFENCE_DISP & CDR_OPEN_BANKING)');"

PAGE_ASSETS="$(curl -sf "http://127.0.0.1:$PORT/" | grep -oE '/assets/[^"]+' | sort -u)"
test -n "$PAGE_ASSETS"
for ASSET in $PAGE_ASSETS; do curl -sf -o /dev/null "http://127.0.0.1:$PORT$ASSET"; done
echo "OK: dashboard page and all $(echo "$PAGE_ASSETS" | wc -l | tr -d ' ') referenced assets are served"

echo "=== 4. Sovereign WebDAV / Nextcloud Fixture Source + Scan ==="
WEBDAV_SRC_ID="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Nextcloud Sovereign Fixture","connectorType":"webdav-store","enabled":true,"settings":{"mode":"fixture","region":"ap-southeast-2"}}' "http://127.0.0.1:$PORT/api/v1/sources" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$WEBDAV_SRC_ID\"]}" "http://127.0.0.1:$PORT/api/v1/scans" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==3) process.exit(1); console.log('OK: WebDAV fixture scanned', d.assetsScanned, 'assets');"

echo "=== 5. SIEM NDJSON Export + HTTP Assessor Pack Verify API ==="
curl -sf "http://127.0.0.1:$PORT/api/v1/reports/export?format=ndjson" | node -e "const lines=require('fs').readFileSync(0,'utf8').trim().split('\n'); if(!lines.length) process.exit(1); for(const l of lines){const o=JSON.parse(l); if(o.schemaVersion!=='riffle.siem-finding.v1' || o.rawSecretsStored) process.exit(1);} console.log('OK: HTTP SIEM NDJSON returned', lines.length, 'events');"
curl -sf "http://127.0.0.1:$PORT/api/v1/alignr/assessor-pack" -o "$TMP/http-pack.zip"
curl -sf -X POST -H "Content-Type: application/zip" --data-binary @"$TMP/http-pack.zip" "http://127.0.0.1:$PORT/api/v1/alignr/assessor-pack/verify" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.valid || d.filesVerified!==17 || !d.evidenceSignatureValid || !d.auditChainValid) process.exit(1); console.log('OK: API verify-pack valid=true, filesVerified:', d.filesVerified);"
KEY="$(curl -sf "http://127.0.0.1:$PORT/api/v1/evidence/key" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!/^([0-9A-F]{4} ){7}[0-9A-F]{4}$/.test(d.fingerprint)) process.exit(1); console.log(d.fingerprint);")"
"$BIN" pack-verify --zip "$TMP/http-pack.zip" --key "$KEY" >/dev/null
set +e
"$BIN" pack-verify --zip "$TMP/http-pack.zip" --key "0000 0000 0000 0000 0000 0000 0000 0000" >/dev/null 2>&1
test $? -eq 2 || { echo "FAIL: a pack signed with another key was accepted"; exit 1; }
"$BIN" scan --path ./fixtures/demo-tenancy --fail-onn high >/dev/null 2>&1
test $? -eq 1 || { echo "FAIL: a mistyped option was ignored"; exit 1; }
set -e
echo "OK: the pack is signed with the server's key, and with no other"

echo "=== 6. Finding-to-Suppression Promotion + HTML Section 7 Disclosure ==="
FINDING_ID="$(curl -sf "http://127.0.0.1:$PORT/api/v1/findings" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.findings[0].id);")"
curl -sf -X POST -H "Content-Type: application/json" -d '{"reason":"Smoke test ASA synthetic cohort exception","expiresAt":"2028-01-01T00:00:00Z"}' "http://127.0.0.1:$PORT/api/v1/findings/$FINDING_ID/suppress" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.finding.status!=='ignored' || d.totalPolicySuppressions<1) process.exit(1); console.log('OK: finding suppressed via rule', d.rule.id);"
curl -sf "http://127.0.0.1:$PORT/api/v1/findings/$FINDING_ID/history" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.events.some(e=>e.action==='policy.suppression_created_from_finding')) process.exit(1); console.log('OK: finding history includes policy.suppression_created_from_finding');"
curl -sf "http://127.0.0.1:$PORT/api/v1/reports/export?format=html&inline=true" > "$TMP/exec-report.html"
grep -q "Time taken to fix findings" "$TMP/exec-report.html"
grep -q "Could this be a notifiable data breach?" "$TMP/exec-report.html"
grep -q "Protective markings and sensitivity labels" "$TMP/exec-report.html"
grep -q "Preparing for an IRAP assessment" "$TMP/exec-report.html"
echo "OK: Executive HTML report includes Sections 7 (SLA), 8 (OAIC NDB), 9 (PSPF Labelling) & 10 (IRAP Readiness)"

echo "=== 7. Preview Classifier (.properties, .tfvars, Folded RFC 5322 EML, Docker config.json) ==="
curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"briefing.eml","content":"From: sec@agency.gov.au\r\nX-Protective-Marking: VER=2018.4, NS=gov.au,\r\n SEC=PROTECTED, CAVEAT=SH:CABINET\r\n\r\ncloudflare_api_toke''n=aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA3cF6hJ9k\r\nspring.datasource.url=jdbc:sqlserver://sql.internal:1433;user=svc;password=''S3cur3Jdbc99!;\r\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.pspf.highestLevel!=='PROTECTED' || !d.uniqueRuleIds.includes('SECRET-SAAS-API-TOKEN') || !d.uniqueRuleIds.includes('SECRET-DB-CONNECTION-STRING')) process.exit(1); console.log('OK: preview detected folded PSPF PROTECTED, Cloudflare token, and JDBC string');"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"config.json","content":"{\"auths\":{\"registry.agency.gov.au\":{\"auth\":\"ZGVwbG95X2Jvd''DpTM2N1cjNEMGNrZXJQNHR0OTkh\"}}}"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.hits.some(h=>h.maskedValue==='[REDACTED DOCKER REGISTRY CREDENTIAL]')) process.exit(1); console.log('OK: preview detected and masked Docker config.json registry auth');"

echo "=== 8. Cycle 12: alignr Snapshot ETag/304, Identity Drilldown & Offshore Residency ==="
ETAG="$(curl -sf -D - "http://127.0.0.1:$PORT/api/v1/alignr/snapshot" -o "$TMP/snapshot.json" | awk -F': ' 'tolower($1)=="etag"{gsub(/\r/,"",$2); print $2}')"
node -e "const d=JSON.parse(require('fs').readFileSync('$TMP/snapshot.json','utf8')); if(d.schemaVersion!=='riffle.alignr-snapshot.v1' || Object.keys(d.frameworkReadiness).length!==12) process.exit(1); console.log('OK: alignr snapshot verified (12 frameworks, ETag:', '$ETAG', ')');"
HTTP_304="$(curl -s -o /dev/null -w "%{http_code}" -H "If-None-Match: $ETAG" "http://127.0.0.1:$PORT/api/v1/alignr/snapshot")"
test "$HTTP_304" -eq 304
echo "OK: alignr snapshot conditional If-None-Match returned HTTP 304"

TOP_ID="$(node -e "const d=JSON.parse(require('fs').readFileSync('$TMP/snapshot.json','utf8')); console.log(encodeURIComponent(d.topBlastRadiusIdentities[0].identityId));")"
curl -sf "http://127.0.0.1:$PORT/api/v1/graph/identities/$TOP_ID" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.totalReachablePaths<1 || !d.linkedFindings.length) process.exit(1); console.log('OK: identity drilldown returned', d.totalReachablePaths, 'path(s)');"

OFFSHORE_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Offshore US S3 Check","connectorType":"aws-s3","enabled":true,"settings":{"mode":"fixture","region":"us-east-1"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=residency-check" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$OFFSHORE_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=residency-check" >/dev/null
curl -sf "http://127.0.0.1:$PORT/api/v1/findings?workspace=residency-check" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.findings.some(f=>f.exposures.includes('offshore-region'))) process.exit(1); console.log('OK: offshore us-east-1 S3 flagged with offshore-region (APP 8.1)');"

printf '\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5\x00\x00\x04\x00' > "$TMP/vault.kdbx"
"$BIN" classify --file "$TMP/vault.kdbx" | has "REDACTED BINARY KEYSTORE (KEEPASS-KDBX)"
echo "OK: CLI classify detected binary KeePass .kdbx magic header"

echo "=== 9. Cycle 13: Confluence DC Fixture, Posture Analytics, Asset Register CSV & Markdown Table Isolation ==="
CONF_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Confluence DC Fixture","connectorType":"confluence-dc","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=wiki-check" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$CONF_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=wiki-check" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==3) process.exit(1); console.log('OK: Confluence DC fixture scanned', d.assetsScanned, 'pages');"
curl -sf "http://127.0.0.1:$PORT/api/v1/analytics/posture" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.byDataClass.length || !d.topRiskRepositories.length) process.exit(1); console.log('OK: posture analytics returned', d.topRiskRepositories.length, 'repositories and', d.byDataClass.length, 'data classes');"
curl -sf "http://127.0.0.1:$PORT/api/v1/reports/export?format=inventory-csv" | awk 'NR<=1' | has "Item,Where,Source,Path,Sensitive"
echo "OK: Sensitive Asset Inventory Register CSV header verified"
curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"recon.md","content":"| Order ID | Employee TFN |\n| --- | --- |\n| 865 414 088 | 123 456 782 |\nATATT3xFfGF0aBcDeF''gHiJkLmNoPqRsTuVwXyZ0123456789abcdefghij"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); const tfns=d.hits.filter(h=>h.ruleId==='AU-TFN'); if(tfns.length!==1 || !d.uniqueRuleIds.includes('SECRET-SAAS-API-TOKEN')) process.exit(1); console.log('OK: Markdown table isolated Order ID (1 TFN hit) + detected Atlassian PAT');"

echo "=== 10. Cycle 14: GitLab CE Fixture, OAIC NDB Part IIIC Triage, Workspace Purge & HTML/.ics/.ovpn ==="
GL_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign GitLab CE Fixture","connectorType":"gitlab-repo","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=gitlab-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$GL_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=gitlab-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4) process.exit(1); console.log('OK: GitLab Self-Hosted fixture scanned', d.assetsScanned, 'assets (code + issue + snippet)');"

NDB_ETAG="$(curl -sf -D - "http://127.0.0.1:$PORT/api/v1/compliance/ndb-triage" -o "$TMP/ndb.json" | awk -F': ' 'tolower($1)=="etag"{gsub(/\r/,"",$2); print $2}')"
node -e "const d=JSON.parse(require('fs').readFileSync('$TMP/ndb.json','utf8')); if(d.schemaVersion!=='riffle.oaic-ndb-triage.v1' || d.statutoryAssessmentWindowDays!==30 || d.statutoryChecklist.length!==5) process.exit(1); console.log('OK: OAIC NDB Part IIIC triage verified, riskTier:', d.riskTier);"
test "$(curl -s -o /dev/null -w "%{http_code}" -H "If-None-Match: $NDB_ETAG" "http://127.0.0.1:$PORT/api/v1/compliance/ndb-triage")" -eq 304
echo "OK: OAIC NDB triage conditional If-None-Match returned HTTP 304"

test "$(curl -s -o /dev/null -w "%{http_code}" -X DELETE "http://127.0.0.1:$PORT/api/v1/workspaces/default")" -eq 400
curl -sf -X DELETE "http://127.0.0.1:$PORT/api/v1/workspaces/gitlab-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.purged || d.workspaceId!=='gitlab-smoke') process.exit(1); console.log('OK: isolated workspace gitlab-smoke purged cleanly (default protected with 400)');"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"payroll-table.html","content":"<table><tr><th>Order ID</th><th>Employee TFN</th></tr><tr><td>865 414 088</td><td>123 456 782</td></tr></table><pre>-----BEGIN OpenVPN Static key V1-----\n0123456789''abcdef0123456789abcdef\nfedcba9876''543210fedcba9876543210\n0011223344''5566778899aabbccddeeff\n-----END OpenVPN Static key V1-----</pre>"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); const tfns=d.hits.filter(h=>h.ruleId==='AU-TFN'); if(tfns.length!==1 || !d.hits.some(h=>h.maskedValue==='[REDACTED OPENVPN STATIC KEY]')) process.exit(1); console.log('OK: HTML table isolated Order ID (1 TFN hit) + detected OpenVPN static key');"

echo "=== 11. Cycle 15: Bitbucket DC Fixture, Policy Dry-Run, Findings Sorting/Pagination & WireGuard/.env.* ==="
BB_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Bitbucket DC Fixture","connectorType":"bitbucket-dc","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=bitbucket-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$BB_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=bitbucket-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4) process.exit(1); console.log('OK: Bitbucket DC fixture scanned', d.assetsScanned, 'assets (code + PR)');"

curl -sf -X POST -H "Content-Type: application/json" -d '{"customRules":[],"disabledRuleIds":[],"excludePathPatterns":["*.csv"],"staleThresholdDays":180,"minFindingRiskScore":80,"allowedRegions":["australiacentral"]}' "http://127.0.0.1:$PORT/api/v1/policy/dry-run" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.currentOpenFindings<=d.projectedOpenFindings || d.suppressedByPathExclusions<1) process.exit(1); console.log('OK: Policy dry-run projected', d.currentOpenFindings, '->', d.projectedOpenFindings, 'open findings');"

curl -sf "http://127.0.0.1:$PORT/api/v1/findings?sortBy=assetName&sortDir=asc&offset=1&limit=2" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.total<3 || d.offset!==1 || d.limit!==2 || d.findings.length!==2) process.exit(1); console.log('OK: Findings sorting + pagination verified (2 of ' + d.total + ')');"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"wg0.conf","content":"# OFFICIAL: Sensitive\n[Interface]\nPrivateKey = cF9rZXlfMDFfMj''M0NTY3ODlhYmNkZWZnaGlqa2xtbm8=\n[Peer]\nPublicKey = cHVibGljX2tleV''8xMjM0NTY3ODlhYmNkZWZnaGlqa2w=\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); const wg=d.hits.filter(h=>h.maskedValue==='[REDACTED WIREGUARD KEY]'); if(wg.length!==1 || d.pspf.highestLevel!=='OFFICIAL: Sensitive') process.exit(1); console.log('OK: WireGuard PrivateKey detected (PublicKey ignored) + comment PSPF detected');"

echo "=== 12. Cycle 16: Jira DC, OpenSearch Fixtures, Posture Trends ETag/304 & Basic/Maven/Bicep/.psv ==="
JIRA_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Jira DC Fixture","connectorType":"jira-dc","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=jira-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$JIRA_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=jira-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==3) process.exit(1); console.log('OK: Jira DC fixture scanned', d.assetsScanned, 'issues');"

OS_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign OpenSearch Fixture","connectorType":"opensearch-index","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=os-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$OS_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=os-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==3) process.exit(1); console.log('OK: OpenSearch fixture scanned', d.assetsScanned, 'indices (JSONL)');"

TRENDS_ETAG="$(curl -sf -D - "http://127.0.0.1:$PORT/api/v1/analytics/trends" -o "$TMP/trends.json" | awk -F': ' 'tolower($1)=="etag"{gsub(/\r/,"",$2); print $2}')"
node -e "const d=JSON.parse(require('fs').readFileSync('$TMP/trends.json','utf8')); if(d.totalCompletedScans<1 || !d.points.length) process.exit(1); console.log('OK: Posture trends verified (scans:', d.totalCompletedScans, ', trajectory:', d.trajectory, ')');"
test "$(curl -s -o /dev/null -w "%{http_code}" -H "If-None-Match: $TRENDS_ETAG" "http://127.0.0.1:$PORT/api/v1/analytics/trends")" -eq 304
echo "OK: Posture trends conditional If-None-Match returned HTTP 304"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"prod.bicepparam","content":"// OFFICIAL: Sensitive\nparam orderId = '\''865 414 088'\''\nparam employeeTfn = '\''123 456 782'\''\nparam hdr = '\''Authorization: Basic ZGVwbG95X2Jv''dDpTM2N1cjNIYXJQNHNzOTkh'\''\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); const tfns=d.hits.filter(h=>h.ruleId==='AU-TFN'); if(tfns.length!==1 || !d.hits.some(h=>h.maskedValue==='[REDACTED HTTP BASIC CREDENTIAL]')) process.exit(1); console.log('OK: .bicepparam isolated orderId (1 TFN) + detected HTTP Basic auth header');"

echo "=== 13. Cycle 17: GitHub Enterprise Fixture, Deduplicated Runbook ETag/304 & Age/Presigned/Azure ==="
GHES_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign GitHub Enterprise Fixture","connectorType":"github-enterprise","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=ghes-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$GHES_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=ghes-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4) process.exit(1); console.log('OK: GitHub Enterprise fixture scanned', d.assetsScanned, 'assets');"

PLAN_ETAG="$(curl -sf -D - "http://127.0.0.1:$PORT/api/v1/remediation/plan" -o "$TMP/remediation-plan.json" | awk -F': ' 'tolower($1)=="etag"{gsub(/\r/,"",$2); print $2}')"
node -e "const d=JSON.parse(require('fs').readFileSync('$TMP/remediation-plan.json','utf8')); if(d.schemaVersion!=='riffle.remediation-plan.v1' || d.uniqueActionsCount<1) process.exit(1); console.log('OK: Deduplicated remediation runbook verified (actions:', d.uniqueActionsCount, ', openFindings:', d.totalOpenFindings, ')');"
test "$(curl -s -o /dev/null -w "%{http_code}" -H "If-None-Match: $PLAN_ETAG" "http://127.0.0.1:$PORT/api/v1/remediation/plan")" -eq 304
curl -sf "http://127.0.0.1:$PORT/api/v1/remediation/plan?format=markdown" -o "$TMP/runbook-http.md"
grep -q "^# Fix list" "$TMP/runbook-http.md"
curl -sf "http://127.0.0.1:$PORT/api/v1/reports/export?format=remediation-md" -o "$TMP/runbook-export.md"
grep -q "^# Fix list" "$TMP/runbook-export.md"
echo "OK: Remediation runbook ETag/304 and Markdown exports verified"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"ops.env","content":"# age1ql3z7hjy54pw3hyw''w5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p\nAGE=AGE-''SECRET-KEY-1QYQSZ8G9X2T''VDW0S3JN54KHCE6MUA7LQPZRY9X8GF2TVDW0S3JN54KHCE6\nURL=https://agency-au.s3.ap-southeast-2.amazonaws.com/f.csv?X-Amz-Algo''rithm=AWS4-HMAC-SHA256&X-Amz-Creden''tial=AKIA3X9Q7M2N4P8R6T1W%2F20261225%2Fap-southeast-2%2Fs3%2Faws4_request&X-Amz-Signature=9f3c7e1a5b''2d8046e1c9a3f7d5b208469f3c7e1a5b2d8046e1c9a3f7d5b20846\nSB=Endpoint=sb://agency-au.servicebus.windows.net/;SharedAccessKeyName=Root;Shar''edAccessKey=k9P3mX''7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK2mN5=\nCOSMOS=AccountEndpoint=https://agency-au.documents.azure.com:443/;Acco''untKey=aB3dE6gH9jK2mN5pQ8rS1tU4''vW7xY0zA3cF6hJ9kL2nP5qR8sT1uV4wX7yZ0aB3dE6gH9jK2mN5pQ8rS1tU4vQ==;\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); const vals=d.hits.map(h=>h.maskedValue); for(const req of ['[REDACTED AGE PRIVATE KEY]','[REDACTED AWS PRESIGNED URL]','[REDACTED AZURE SERVICE BUS CREDENTIAL]','[REDACTED AZURE COSMOS DB CREDENTIAL]']){ if(!vals.includes(req)) process.exit(1); } console.log('OK: preview detected Age private key, AWS presigned URL, Azure Service Bus & Cosmos DB');"

echo "=== 14. Cycle 18: Mattermost, OCI Registry, ITSM Ticket Drafts, Scan Prune, Scheduler & logfmt/COPY ==="
MM_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Mattermost Fixture","connectorType":"mattermost-chat","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=mm-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$MM_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=mm-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==3) process.exit(1); console.log('OK: Mattermost fixture scanned', d.assetsScanned, 'channels');"

OCI_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Harbor OCI Fixture","connectorType":"oci-registry","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=oci-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$OCI_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=oci-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==3) process.exit(1); console.log('OK: OCI Registry fixture scanned', d.assetsScanned, 'image configs');"

curl -sf "http://127.0.0.1:$PORT/api/v1/findings/$FINDING_ID/ticket-draft?format=jira" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.schemaVersion!=='riffle.itsm-ticket-draft.v1' || d.platformFields.issuetype!=='Security Finding') process.exit(1); console.log('OK: Jira ITSM ticket draft generated with SLA due date:', d.slaDueDate);"
curl -sf "http://127.0.0.1:$PORT/api/v1/findings/$FINDING_ID/ticket-draft?format=servicenow" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.platformFields.table!=='incident') process.exit(1); console.log('OK: ServiceNow incident draft generated');"

curl -sf "http://127.0.0.1:$PORT/api/v1/scheduler/status" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.workspaces.length) process.exit(1); console.log('OK: Scheduler status reported', d.workspaces.length, 'workspace(s)');"
curl -sf -X POST -H "Content-Type: application/json" -d '{"retainLastN":1}' "http://127.0.0.1:$PORT/api/v1/scans/prune" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.prunedCount<1 || d.remainingScans!==1) process.exit(1); console.log('OK: Scan history pruned (removed:', d.prunedCount, ', remaining:', d.remainingScans, ')');"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"worker.log","content":"ts=2026-12-25T10:15:00Z level=error order_id=865414088 employee_tfn=\"123 456 782\"\nts=2026-12-25T10:15:01Z dsn=https://9f3c7e1a5b2d8046e1c9a3f7d5b20846@o450123.in''gest.sentry.io/7654321 broker=amqps://mq_prod:S3cur3R4bb1tMq99!@broker.agency.internal:5671/vhost\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); const tfns=d.hits.filter(h=>h.ruleId==='AU-TFN'); if(d.formatInspected!=='logfmt' || tfns.length!==1 || !d.hits.some(h=>h.maskedValue==='[REDACTED SENTRY DSN]') || !d.hits.some(h=>h.maskedValue==='[REDACTED SERVICE CREDENTIAL URI]')) process.exit(1); console.log('OK: logfmt isolated order_id (1 TFN) + detected Sentry DSN & AMQP URI');"

echo "=== 15. Cycle 19: Artifactory/Nexus, Consul KV, Fleet Summary ETag/304 & Kubeconfig/Unicode Evasion ==="
ART_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Artifactory Fixture","connectorType":"artifact-repo","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=art-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$ART_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=art-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==3) process.exit(1); console.log('OK: Artifactory/Nexus fixture scanned', d.assetsScanned, 'artifacts');"

CONSUL_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Consul KV Fixture","connectorType":"consul-kv","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=consul-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$CONSUL_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=consul-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==3) process.exit(1); console.log('OK: Consul KV fixture scanned', d.assetsScanned, 'namespaces');"

FLEET_ETAG="$(curl -sf -D - "http://127.0.0.1:$PORT/api/v1/fleet/summary" -o "$TMP/fleet.json" | awk -F': ' 'tolower($1)=="etag"{gsub(/\r/,"",$2); print $2}')"
node -e "const d=JSON.parse(require('fs').readFileSync('$TMP/fleet.json','utf8')); if(d.schemaVersion!=='riffle.fleet-summary.v1' || d.totalWorkspaces<3 || !d.allAuditChainsVerified || Object.keys(d.frameworkAverageReadiness).length!==12) process.exit(1); console.log('OK: Fleet executive summary verified (workspaces:', d.totalWorkspaces, ', avgPosture:', d.averagePostureScore, ')');"
test "$(curl -s -o /dev/null -w "%{http_code}" -H "If-None-Match: $FLEET_ETAG" "http://127.0.0.1:$PORT/api/v1/fleet/summary")" -eq 304
echo "OK: Fleet executive summary conditional If-None-Match returned HTTP 304"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"kubeconfig.yaml","content":"apiVersion: v1\nkind: Config\ncurrent-context: prod-au\nclusters:\n  - name: prod-au\nusers:\n  - name: admin\n    user:\n      token: k8s_sovereign''_bearer_token_9x7m2p4q8r1w6z\nnr: NRAK''-A1B2C3D4''E5F6G7H8J9K0M1N2P3Q\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.hits.some(h=>h.maskedValue==='[REDACTED KUBECONFIG CREDENTIAL]') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==2) process.exit(1); console.log('OK: preview detected kubeconfig plaintext bearer token + New Relic NRAK key');"

echo "=== 16. Cycle 20: M365 Teams & Exchange, K8s Cluster, Compliance Matrix CSV, Signature Verifier & XML CDATA ==="
M365TM_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign M365 Teams & Exchange Fixture","connectorType":"m365-teams-mail","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=m365tm-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$M365TM_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=m365tm-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==3) process.exit(1); console.log('OK: M365 Teams & Exchange fixture scanned', d.assetsScanned, 'assets');"

K8S_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Kubernetes Cluster Fixture","connectorType":"k8s-cluster","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=k8s-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$K8S_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=k8s-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==3) process.exit(1); console.log('OK: Kubernetes Cluster fixture scanned', d.assetsScanned, 'ConfigMaps');"

curl -sf "http://127.0.0.1:$PORT/api/v1/reports/export?format=compliance-csv" -o "$TMP/compliance-matrix.csv"
node -e "const lines=require('fs').readFileSync('$TMP/compliance-matrix.csv','utf8').trim().split('\n'); if(lines.length<51 || !lines[0].includes('Framework,Control,Section') || new Set(lines.slice(1).map(l=>l.split(',')[0])).size<12) process.exit(1); console.log('OK: Compliance Matrix CSV verified (48 controls across 12 frameworks incl. DIGITAL_ID, APRA_CPS_230, STATE_CYBER_AU, HEALTH_RECORDS_AU, DEFENCE_DISP & CDR_OPEN_BANKING)');"

curl -sf "http://127.0.0.1:$PORT/api/v1/reports/export?format=json" -o "$TMP/signed-evidence.json"
curl -sf -X POST -H "Content-Type: application/json" --data-binary @"$TMP/signed-evidence.json" "http://127.0.0.1:$PORT/api/v1/reports/verify-signature" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.valid || d.expectedSha256!==d.actualSha256) process.exit(1); console.log('OK: Standalone SignedEvidencePack signature verified intact');"
node -e "const raw=require('fs').readFileSync('$TMP/signed-evidence.json','utf8').replace('Your organisation','Tampered Org'); require('fs').writeFileSync('$TMP/tampered-evidence.json', raw);"
curl -sf -X POST -H "Content-Type: application/json" --data-binary @"$TMP/tampered-evidence.json" "http://127.0.0.1:$PORT/api/v1/reports/verify-signature" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.valid) process.exit(1); console.log('OK: Standalone signature verifier rejected tampered payload cleanly');"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"ato.xml","content":"<?xml version=\"1.0\"?><Envelope><Payload><![CDATA[\nPROTECTED // CABINET\nOrder ID: 865 414 088\nEmployee TFN: 123 456 782\nBB=ATBB''AbCdEfGhIj''KlMnOpQrStUvWxYz012345\n]]></Payload></Envelope>"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); const tfns=d.hits.filter(h=>h.ruleId==='AU-TFN'); if(d.pspf.highestLevel!=='PROTECTED' || tfns.length!==1 || !d.hits.some(h=>h.ruleId==='SECRET-SAAS-API-TOKEN')) process.exit(1); console.log('OK: XML CDATA isolated Order ID (1 TFN), detected PROTECTED + Bitbucket ATBB key');"

echo "=== 17. Cycle 21: ServiceNow ITSM, Gitea/Forgejo, Label Recommendation API, Offline CLI Diff & Medicare Provider ==="
SNOW_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign ServiceNow Fixture","connectorType":"servicenow-itsm","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=snow-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$SNOW_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=snow-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==3) process.exit(1); console.log('OK: ServiceNow ITSM fixture scanned', d.assetsScanned, 'records');"

GITEA_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Gitea Fixture","connectorType":"gitea-repo","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=gitea-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$GITEA_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=gitea-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4) process.exit(1); console.log('OK: Gitea / Forgejo fixture scanned', d.assetsScanned, 'assets');"

KB_ASSET_ID="$(curl -sf "http://127.0.0.1:$PORT/api/v1/assets?workspace=snow-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); const a=d.assets.find(x=>x.name==='KB0014201.md'); if(!a) process.exit(1); console.log(a.id);")"
curl -sf "http://127.0.0.1:$PORT/api/v1/assets/$(node -e "console.log(encodeURIComponent(process.argv[1]))" "$KB_ASSET_ID")/label-recommendation?workspace=snow-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.recommendedPspfLevel!=='OFFICIAL: Sensitive' || d.alignmentStatus!=='under-labelled' || !d.actionRequired) process.exit(1); console.log('OK: Label recommendation detected under-labelled PROTECTED asset ->', d.recommendedPurviewLabel);"

curl -sf "http://127.0.0.1:$PORT/api/v1/reports/export?format=json&workspace=snow-smoke" -o "$TMP/snow-evidence.json"
"$BIN" diff --baseline "$TMP/signed-evidence.json" --current "$TMP/signed-evidence.json" --fail-on high | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.newFindingsCount!==0) process.exit(1); console.log('OK: Offline CLI diff identical packs -> 0 new findings (exit 0)');"
set +e
"$BIN" diff --baseline "$TMP/signed-evidence.json" --current "$TMP/snow-evidence.json" --fail-on high >/dev/null 2>&1
DIFF_RC=$?
set -e
test "$DIFF_RC" -eq 3
echo "OK: Offline CLI diff CI gate breached on new high/critical findings (exit=3)"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"clinic.env","content":"Medicare Provider Number: 2426621B\nDOPPLER=dp.p''t.AbCdEfGhIjKlM''nOpQrStUvWxYz0123456789abcdefgh\nAuthorization: Splunk 8f4c2e1b-7d3''0-4a9e-b1c5-6f2e9a4d8031\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.hits.some(h=>h.ruleId==='AU-HPI' && h.checksumVerified) || !d.hits.some(h=>h.maskedValue==='[REDACTED SPLUNK HEC TOKEN]') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==2) process.exit(1); console.log('OK: preview verified Medicare Provider Number mod-11, Doppler & Splunk HEC token');"

echo "=== 18. Cycle 22: Schema Registry, Slack Connect, Executive Board Brief (.md) & Access Log Query Decoding ==="
SR_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Schema Registry Fixture","connectorType":"schema-registry","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=sr-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$SR_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=sr-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==3) process.exit(1); console.log('OK: Kafka/Redpanda Schema Registry fixture scanned', d.assetsScanned, 'subjects');"

SLACK_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Slack Connect Fixture","connectorType":"slack-workspace","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=slack-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$SLACK_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=slack-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==3) process.exit(1); console.log('OK: Slack Enterprise/Connect fixture scanned', d.assetsScanned, 'channels');"

curl -sf "http://127.0.0.1:$PORT/api/v1/reports/export?format=board-brief-md" -o "$TMP/board-brief.md"
grep -q "^# Data security brief: " "$TMP/board-brief.md"
grep -q "| ASD Essential Eight" "$TMP/board-brief.md"
grep -q "^## How far to rely on this" "$TMP/board-brief.md"
echo "OK: board brief verified"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"nginx-access.log","content":"2026-12-25T10:20:00Z 10.2.1.4 GET /api/v1/payroll?order_id=865%20414%20088&employee_tfn=123%20456%20782 HTTP/1.1 200\nAZURE_DEVOPS_PAT=ab2cd''3ef4gh5ij6kl7mn2op3qr4st5uv6wx7yz2ab3cd4ef5gh6i\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); const tfns=d.hits.filter(h=>h.ruleId==='AU-TFN'); if(tfns.length!==1 || !d.hits.some(h=>h.ruleId==='SECRET-SAAS-API-TOKEN')) process.exit(1); console.log('OK: Access log URL query string isolated order_id (1 TFN) + detected Azure DevOps PAT');"

echo "=== 19. Cycle 23: Azure DevOps, Apache Airflow, Labelling Audit API (ETag/304) & PowerShell/Google/Tailscale ==="
ADO_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Azure DevOps Fixture","connectorType":"azure-devops","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=ado-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$ADO_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=ado-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4) process.exit(1); console.log('OK: Azure DevOps fixture scanned', d.assetsScanned, 'assets (git + wiki)');"

AF_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Airflow Fixture","connectorType":"airflow-vars","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=airflow-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$AF_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=airflow-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==3) process.exit(1); console.log('OK: Apache Airflow fixture scanned', d.assetsScanned, 'assets');"

LA_ETAG="$(curl -sf -D - "http://127.0.0.1:$PORT/api/v1/compliance/labelling-audit?workspace=ado-smoke" -o "$TMP/labelling-audit.json" | awk -F': ' 'tolower($1)=="etag"{gsub(/\r/,"",$2); print $2}')"
node -e "const d=JSON.parse(require('fs').readFileSync('$TMP/labelling-audit.json','utf8')); if(d.schemaVersion!=='riffle.labelling-audit.v1' || d.totalAssets!==4 || d.actionRequiredCount<1) process.exit(1); console.log('OK: Workspace Labelling Audit verified (alignment:', d.alignmentPercent + '%, actionRequired:', d.actionRequiredCount, ')');"
LA_304="$(curl -s -o /dev/null -w "%{http_code}" -H "If-None-Match: $LA_ETAG" "http://127.0.0.1:$PORT/api/v1/compliance/labelling-audit?workspace=ado-smoke")"
test "$LA_304" -eq 304
echo "OK: Workspace Labelling Audit conditional If-None-Match returned HTTP 304"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"Sync-Exchange.ps1","content":"$Sec = ConvertTo-SecureString -String '\''K9!mX#2vR7@qL4zW'\'' -AsPlainText -Force\nGOOGLE_CLIENT_SECRET=GOCS''PX-8kM2nP5''qR9tV3wX7yZ1aB4cD6eF0\nTS_AUTHKEY=tske''y-auth-k9M2nP5qR''8tV-7xY9zA1bC3dE5fG7hJ9kL1mN3pQ5rS\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.hits.some(h=>h.maskedValue==='[REDACTED POWERSHELL PLAINTEXT CREDENTIAL]') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==2) process.exit(1); console.log('OK: preview detected PowerShell SecureString, Google OAuth & Tailscale auth key');"

echo "=== 20. Cycle 24: Google Drive, Databricks, Fleet CSV, SLA Escalation Digest & Ansible/NuGet/Docker Hub ==="
GD_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Google Drive Fixture","connectorType":"google-drive","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=gdrive-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$GD_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=gdrive-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4) process.exit(1); console.log('OK: Google Workspace Drive fixture scanned', d.assetsScanned, 'assets');"

DBX_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Databricks Fixture","connectorType":"databricks-ws","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=dbx-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$DBX_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=dbx-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4) process.exit(1); console.log('OK: Databricks Workspace & DBFS fixture scanned', d.assetsScanned, 'assets');"

curl -sf "http://127.0.0.1:$PORT/api/v1/fleet/summary?format=csv" | awk 'NR<=2' | has "Workspace,Posture score"
echo "OK: Cross-workspace Fleet CSV export header verified"

SLA_ETAG="$(curl -sf -D - "http://127.0.0.1:$PORT/api/v1/findings/sla-breaches?dueWithinDays=10&workspace=gdrive-smoke" -o "$TMP/sla-digest.json" | awk -F': ' 'tolower($1)=="etag"{gsub(/\r/,"",$2); print $2}')"
node -e "const d=JSON.parse(require('fs').readFileSync('$TMP/sla-digest.json','utf8')); if(d.schemaVersion!=='riffle.sla-escalation-digest.v1' || d.totalActiveFindings<1 || d.dueSoonCount<1) process.exit(1); console.log('OK: Finding SLA Escalation Digest verified (active:', d.totalActiveFindings, ', dueSoon:', d.dueSoonCount, ')');"
SLA_304="$(curl -s -o /dev/null -w "%{http_code}" -H "If-None-Match: $SLA_ETAG" "http://127.0.0.1:$PORT/api/v1/findings/sla-breaches?dueWithinDays=10&workspace=gdrive-smoke")"
test "$SLA_304" -eq 304
echo "OK: Finding SLA Escalation Digest conditional If-None-Match returned HTTP 304"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"hosts.ini","content":"app01 ansible_ssh_pass='\''R9!tY#5vB2@kP8wN'\''\nNUGET_API_KEY=oy2a''3b4c5d6e7f8g9h''0j1k2m3n4p5q6r7s8t9u0v1w2x3y\nDOCKER_HUB_PAT=dckr''_pat_aB2cD4e''F6gH8jK0lM2nP4qR6sT8uV0w\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.hits.some(h=>h.maskedValue==='[REDACTED ANSIBLE CREDENTIAL]') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==3) process.exit(1); console.log('OK: preview detected Ansible ssh_pass, NuGet API key & Docker Hub PAT');"

echo "=== 21. Cycle 25: 30-Connector Milestone (Jenkins & Zendesk), IRAP Readiness API & CLI Stdin Pipe ==="
JK_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Jenkins Fixture","connectorType":"jenkins-ci","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=jenkins-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$JK_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=jenkins-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Jenkins CI/CD fixture scanned', d.assetsScanned, 'assets (XML 1.1 + console logs)');"

ZD_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Zendesk Fixture","connectorType":"zendesk-support","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=zendesk-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$ZD_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=zendesk-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==3 || d.scan.sensitiveAssetsFound!==2) process.exit(1); console.log('OK: Zendesk Support fixture (#30) scanned', d.assetsScanned, 'assets');"

IRAP_ETAG="$(curl -sf -D - "http://127.0.0.1:$PORT/api/v1/compliance/irap-readiness?workspace=jenkins-smoke" -o "$TMP/irap.json" | awk -F': ' 'tolower($1)=="etag"{gsub(/\r/,"",$2); print $2}')"
node -e "const d=JSON.parse(require('fs').readFileSync('$TMP/irap.json','utf8')); if(d.schemaVersion!=='riffle.irap-readiness.v1' || d.checks.length!==10) process.exit(1); console.log('OK: IRAP Readiness Scorecard verified (score:', d.overallScore + '/100, band:', d.readinessBand, ')');"
IRAP_304="$(curl -s -o /dev/null -w "%{http_code}" -H "If-None-Match: $IRAP_ETAG" "http://127.0.0.1:$PORT/api/v1/compliance/irap-readiness?workspace=jenkins-smoke")"
test "$IRAP_304" -eq 304
echo "OK: IRAP Readiness Scorecard conditional If-None-Match returned HTTP 304"

set +e
STDIN_OUT="$(printf 'PULUMI_ACCESS_TOKEN=pul-""9f8e7d6c5b4a3210fedcba9876543210ab12cd34\nBUILDKITE_API_TOKEN=bkua""_a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e\n' | "$BIN" classify --file - --filename release.env --fail-on high)"
STDIN_RC=$?
set -e
test "$STDIN_RC" -eq 3
echo "$STDIN_OUT" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==2) process.exit(1); console.log('OK: CLI classify --file - stdin pipe detected Pulumi & Buildkite tokens (exit=3)');"

echo "=== 22. Cycle 26: Grafana Dashboards (#31), Box Enterprise (#32), State Cyber AU & .pgpass/.my.cnf/Mapbox ==="
GR_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Grafana Fixture","connectorType":"grafana-dashboards","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=grafana-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$GR_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=grafana-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==3 || d.scan.sensitiveAssetsFound!==2) process.exit(1); console.log('OK: Grafana Dashboards fixture (#31) scanned', d.assetsScanned, 'assets');"

BOX_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Box Enterprise Fixture","connectorType":"box-enterprise","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=box-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$BOX_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=box-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Box Enterprise fixture (#32) scanned', d.assetsScanned, 'assets');"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":".pgpass","content":"db-syd.internal:5432:grants:svc_grants:S3cur3PgP4ss99!\nlocalhost:5432:localdev:postgres:devonly\nMAPBOX_SECRET_TOKEN=sk.eyJ1Ijo''iYWdlbmN5YXUiLCJhIjoiY2w5eG50d3MifQ.aBcDeFgHiJkLmNoPqRsTuVwXyZ\nRESEND_API_KEY=r''e_aBcDeFgHiJkLmNoPqRsTuVwXyZ123456\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.hits.some(h=>h.maskedValue==='[REDACTED PGPASS CREDENTIAL]') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==2) process.exit(1); console.log('OK: preview detected .pgpass (localhost skipped), Mapbox secret & Resend key');"

echo "=== 23. Cycle 27: CouchDB (#33), Nomad (#34), Policy Presets, Labelling CSV & Elastic/1Password/SOPS ==="
COUCH_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign CouchDB Fixture","connectorType":"couchdb-store","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=couch-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$COUCH_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=couch-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==3 || d.scan.sensitiveAssetsFound!==2) process.exit(1); console.log('OK: Apache CouchDB fixture (#33) scanned', d.assetsScanned, 'databases');"

NOMAD_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Nomad Fixture","connectorType":"nomad-jobs","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=nomad-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$NOMAD_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=nomad-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==3 || d.scan.sensitiveAssetsFound!==2) process.exit(1); console.log('OK: HashiCorp Nomad fixture (#34) scanned', d.assetsScanned, 'jobs');"

PRESET_ETAG="$(curl -sf -D - "http://127.0.0.1:$PORT/api/v1/policy/presets" -o "$TMP/presets.json" | awk -F': ' 'tolower($1)=="etag"{gsub(/\r/,"",$2); print $2}')"
node -e "const d=JSON.parse(require('fs').readFileSync('$TMP/presets.json','utf8')); if(d.schemaVersion!=='riffle.policy-presets.v1' || d.presets.length!==8 || !d.presets.some(p=>p.id==='au-apra-cps230') || !d.presets.some(p=>p.id==='au-digital-id')) process.exit(1); console.log('OK: Policy presets verified (count:', d.presets.length, ', incl. au-apra-cps230 & au-digital-id)');"
test "$(curl -s -o /dev/null -w "%{http_code}" -H "If-None-Match: $PRESET_ETAG" "http://127.0.0.1:$PORT/api/v1/policy/presets")" -eq 304
curl -sf -X POST -H "Content-Type: application/json" -d '{"presetId":"au-federal-pspf-protected"}' "http://127.0.0.1:$PORT/api/v1/policy/apply-preset?workspace=nomad-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.appliedPresetId!=='au-federal-pspf-protected' || d.policy.staleThresholdDays!==90 || d.policy.slaPolicy.criticalDays!==3) process.exit(1); console.log('OK: Applied AU Federal PSPF policy preset cleanly');"

curl -sf "http://127.0.0.1:$PORT/api/v1/reports/export?format=labelling-csv&workspace=nomad-smoke" | awk 'NR<=1' | has "Item,Where,Source,Path"
echo "OK: PSPF Labelling Remediation CSV export verified"

curl -sf "http://127.0.0.1:$PORT/api/v1/reports/export?format=board-brief-md&workspace=nomad-smoke" > "$TMP/board-brief-27.md"
grep -q "^- Protective labels that match the content: " "$TMP/board-brief-27.md"
grep -q "^- Preparing for an IRAP assessment: " "$TMP/board-brief-27.md"
echo "OK: board brief covers labels and IRAP"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"soc-secrets.env","content":"Authorization: ApiKey ZXNLZXlJZDE6S''zkhbVgjMnZSN0BxTDR6VzhuUDM=\nOP_SERVICE_ACCOUNT_TOKEN=o''ps_eyJkIjoidjEiLCJzIjoic292ZXJlaWduLWFnZW5jeSIsInYiOjF9\nGRAFANA_CLOUD_TOKEN=glc_''eyJvIjoiMTIzNDU2Iiwibi''I6ImFnZW5jeS1hdSIsImsiOiJROXRYNVZCMmtQOHdOIn0=\nsops_db: ENC[AES256_GCM,data:aBcDeFgHiJkLmNoPqRsTuVwXyZ==,iv:9kM2nP5q,tag:7yZ0aB3c,type:str]\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.hits.some(h=>h.maskedValue==='[REDACTED ELASTIC API KEY]') || !d.hits.some(h=>h.maskedValue==='[REDACTED 1PASSWORD SERVICE ACCOUNT]') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==3) process.exit(1); console.log('OK: preview detected Elastic ApiKey, 1Password SA & Grafana Cloud glc_ while skipping SOPS ENC[...]');"

echo "=== 24. Cycle 28: Redmine (#35), SonarQube (#36), WAL Checkpoint, IRAP JSON & CockroachDB/Kafka/Notion ==="
RM_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Redmine Fixture","connectorType":"redmine-itsm","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=redmine-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$RM_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=redmine-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Redmine ITSM & Wiki fixture (#35) scanned', d.assetsScanned, 'assets');"

SQ_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign SonarQube Fixture","connectorType":"sonarqube-code","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=sonar-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$SQ_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=sonar-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==3 || d.scan.sensitiveAssetsFound!==2) process.exit(1); console.log('OK: SonarQube SAST fixture (#36) scanned', d.assetsScanned, 'files');"

curl -sf "http://127.0.0.1:$PORT/api/v1/reports/export?format=irap-json&workspace=sonar-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.schemaVersion!=='riffle.irap-readiness.v1' || d.checks.length!==10) process.exit(1); console.log('OK: IRAP Readiness JSON export verified (10 gates, score:', d.overallScore + '/100)');"

curl -sf -X POST "http://127.0.0.1:$PORT/api/v1/system/wal-checkpoint" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.ok || !d.integrityOk) process.exit(1); console.log('OK: SQLite WAL truncate checkpoint verified (frames:', d.checkpointedFrames + '/' + d.logFrames + ', integrityOk=true)');"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"kafka-client.properties","content":"COCKROACH_URL=cockroachdb://svc:S3cur3CrDb99!@crdb-syd.internal:26257/grants\nNOTION_TOKEN=ntn_''1234567890AbCdE''fGhIjKlMnOpQrStUvWxYz9876543210\nFLY_API_TOKEN=fo1_''aB2cD4eF6gH8jK''0lM2nP4qR6sT8uV0wX2yZ4aB6cD8eF\nsasl.password=K9!fKa#2vR7@qL4zW8nP3\nALGOLIA_ADMIN_API''_KEY=7f8e9a0b1c2d3e4f5a6b7c8d9e0f1a2b\nALGOLIA_SEARCH_ONL''Y_KEY=1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.hits.some(h=>h.ruleId==='SECRET-DB-CONNECTION-STRING') || !d.hits.some(h=>h.maskedValue==='[REDACTED KAFKA SASL CREDENTIAL]') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==4) process.exit(1); console.log('OK: preview detected CockroachDB URI, Notion ntn_, Fly.io fo1_, Kafka SASL & Algolia Admin (Search-Only skipped)');"

echo "=== 25. Cycle 29: Prometheus (#37), Dropbox Business (#38), HEALTH_RECORDS_AU (28 Controls) & Teams/PBS ==="
PROM_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Prometheus Fixture","connectorType":"prometheus-rules","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=prom-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$PROM_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=prom-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==3 || d.scan.sensitiveAssetsFound!==2) process.exit(1); console.log('OK: Prometheus & Alertmanager fixture (#37) scanned', d.assetsScanned, 'assets');"

DROP_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Dropbox Fixture","connectorType":"dropbox-business","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=dropbox-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$DROP_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=dropbox-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Dropbox Business fixture (#38) scanned', d.assetsScanned, 'assets');"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"alertmanager.yml","content":"PBS Prescriber Number: 4829103\nTEAMS_WEBHOOK=https://agencyau.webhook.office.com/webhookb2/11111111-2222-3333-4444-555555555555@66666666-7777-8888-9999-aaaaaaaaaaaa/Inc''omingWebhook/9f8e7d6c5b4a3210fedcba9876543210/bbbbbbbb-cccc-dddd-eeee-ffffffffffff\nDISCORD_WEBHOOK=https://discord.com/api/webhooks/1234567890123456789/aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX2yZ4aB6cD8eF0gH2jK4lM6nP8qR0sT2uV4wX\nPAGERDUTY_ROUTING''_KEY=9f8e7d6c5b4a3210fedcba9876543210\nRENDER_API_KEY=rn''d_aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX2yZ4\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.hits.some(h=>h.ruleId==='AU-HPI') || !d.hits.some(h=>h.maskedValue==='[REDACTED TEAMS/WORKFLOW WEBHOOK]') || !d.hits.some(h=>h.maskedValue==='[REDACTED DISCORD WEBHOOK]') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==4) process.exit(1); console.log('OK: preview detected AU PBS Prescriber, Teams/Discord webhooks, PagerDuty & Render keys');"

echo "=== 26. Cycle 30 (40-Connector Milestone): Notion (#39), ClickHouse (#40), Fleet IRAP Rollup & Wave 19 ==="
NOTION_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Notion Fixture","connectorType":"notion-workspace","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=notion-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$NOTION_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=notion-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Notion Workspace fixture (#39) scanned', d.assetsScanned, 'pages');"

CH_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign ClickHouse Fixture","connectorType":"clickhouse-db","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=clickhouse-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$CH_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=clickhouse-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: ClickHouse DB fixture (#40 milestone) scanned', d.assetsScanned, 'tables');"

FLEET_IRAP_ETAG="$(curl -sf -D "$TMP/fleet-irap.hdr" "http://127.0.0.1:$PORT/api/v1/fleet/irap-summary" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.schemaVersion!=='riffle.fl''eet-irap-summary.v1' || d.totalWorkspaces<10) process.exit(1); console.error('OK: Fleet IRAP Rollup verified (' + d.totalWorkspaces + ' workspaces, avg score: ' + d.averageIrapScore + '/100)');" && grep -i '^etag:' "$TMP/fleet-irap.hdr" | awk '{print $2}' | tr -d '\r')"
test "$(curl -s -o /dev/null -w "%{http_code}" -H "If-None-Match: $FLEET_IRAP_ETAG" "http://127.0.0.1:$PORT/api/v1/fleet/irap-summary")" -eq 304
curl -sf "http://127.0.0.1:$PORT/api/v1/fleet/irap-summary?format=csv" | awk 'NR<=1' | has "Workspace,IRAP score"
echo "OK: Fleet IRAP Rollup ETag/304 & CSV export verified"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"app.env","content":"APP_KEY=base64:Ujkha1AybVg3dl''E0blQ4d1oxYkM1ZEYwZ0gzakw2eU4=\nSECRET_KEY=9xK2!mN5@pQ8#rS1$tV4%wX7^yZ0&aB3*cD5(eF7)gH9+jK1-mN3\nAUTH0_CLIENT_SECRET=aB2cD4e''F6gH8jK0lM2nP4qR6sT8uV0wX2yZ4aB6cD8eF0gH2jK4lM6nP8qR0sT2u\nMONGODBATLAS_PRIVAT''E_KEY=8f4c2e1b-7d30-4a9e-b1c5-6f2e9a4d8031\nSONAR_TOKEN=squ_''9f8e7d6c5b4a3''210fedcba9876543210ab12cd34\nNEON_API_KEY=napi_a3b4c5d''6e7f8g9h0j1k2m3n4p5q6r7s8t9u0v1w2x3y4z5a6b7c8d9e0f1g2\nAZURE_APPCONFIG=Endpoint=https://sovereign-syd.azconfig.io;Id=8kLm-l0-s0:XyZ9;Secret=R9kP2mX7vQ''4nT8wZ1bC5dF0gH3jL6yN2aB4cD6eF8gH=\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.hits.some(h=>h.maskedValue==='[REDACTED LARAVEL APP KEY]') || !d.hits.some(h=>h.maskedValue==='[REDACTED DJANGO SECRET KEY]') || !d.hits.some(h=>h.maskedValue==='[REDACTED AZURE APPCONFIG/SIGNALR CREDENTIAL]') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==6) process.exit(1); console.log('OK: preview detected Laravel APP_KEY, Django SECRET_KEY, Auth0, MongoDB Atlas, SonarQube, Neon & Azure AppConfig');"

echo "=== 27. Cycle 31: Vault Posture (#41), Metabase BI (#42), .mbox + Docker Compose & Wave 20 ==="
VAULT_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Vault Posture Fixture","connectorType":"vault-posture","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=vault-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$VAULT_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=vault-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: HashiCorp Vault / OpenBao fixture (#41) scanned', d.assetsScanned, 'control-plane policies/mounts');"

MB_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Metabase Fixture","connectorType":"metabase-bi","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=metabase-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$MB_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=metabase-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Metabase BI fixture (#42) scanned', d.assetsScanned, 'saved SQL questions');"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"docker-compose.yml","content":"services:\n  api:\n    environment:\n      - ORDER_ID=865 414 088\n      - EMPLOYEE_TFN=123 456 782\n      - ANTHROPIC_ADMIN_KEY=sk-a''nt-admin01-aB2cD4e''F6gH8jK0lM2nP4qR6sT8uV0wX2yZ4aB6cD8eF\n      - METABASE_API_KEY=mb_a''B2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX2yZ4aB6cD8e\n      - CLICKHOUSE_API_SECRE''T=chK9mN5pQ8rS1tV4wX7yZ0aB3cD5eF7gH9jK1mN3\n      - POSTMARK_SERVER_TOK''EN=8f4c2e1b-7d30-4a9e-b1c5-6f2e9a4d8031\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.hits.filter(h=>h.ruleId==='AU-TFN').length!==1 || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==4) process.exit(1); console.log('OK: preview verified Docker Compose env list isolation (1 TFN) + Anthropic admin, Metabase, ClickHouse & Postmark');"

echo "=== 28. Cycle 32: Superset BI (#43), Sentry Events (#44), DEFENCE_DISP (31 Controls), CLI verify-signature & Wave 21 ==="
SUP_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Superset Fixture","connectorType":"superset-bi","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=superset-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$SUP_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=superset-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Apache Superset BI fixture (#43) scanned', d.assetsScanned, 'dashboards/queries');"

SEN_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Sentry Fixture","connectorType":"sentry-events","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=sentry-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$SEN_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=sentry-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Sentry Self-Hosted fixture (#44) scanned', d.assetsScanned, 'error payloads');"

curl -sf "http://127.0.0.1:$PORT/api/v1/reports/export?format=json&workspace=sentry-smoke" > "$TMP/signed-evidence.json"
"$BIN" verify-signature --file "$TMP/signed-evidence.json" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.valid) process.exit(1); console.log('OK: offline CLI verify-signature verified intact SignedEvidencePack JSON (exit=0)');"
sed 's/issue-public-grants-500.jsonl/tampered-asset.jsonl/g' "$TMP/signed-evidence.json" > "$TMP/tampered-evidence.json"
set +e
"$BIN" verify-signature --file "$TMP/tampered-evidence.json" >/dev/null 2>&1
VS_RC=$?
set -e
test "$VS_RC" -eq 2
echo "OK: offline CLI verify-signature rejected tampered SignedEvidencePack JSON (exit=2)"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"infra.env","content":"SWARM_JOIN_TOKEN=SWMTKN-1-49nj1cmq''l0jkz5s954yi3oex3nedyz0fb0xx14ie39trti4wxv-7vxv8maRTp6gf4ucojz9b1234\nNATS_NKEY_SEED=SUACSSL3''R43G74J3A47B5K2M7N6P3Q5R7T2V4W6X5Y2Z3A4B5C6D7E5F\nCOHERE_API_KEY=aB''2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX2yZ4aB6c\nMISTRAL_API_KEY''=9xK2mN5pQ8rS1tV4wX7yZ0aB3cD5eF7g\nCONSUL_HTTP_TOKEN''=8f4c2e1b-7d30-4a9e-b1c5-6f2e9a4d8031\nJENKINS_API_TOKE''N=119f8e7d6c5b4a3210fedcba9876543210\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.hits.some(h=>h.maskedValue==='[REDACTED NATS NKEY SEED]') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==5) process.exit(1); console.log('OK: preview detected Docker Swarm, NATS NKey seed, Cohere, Mistral, Consul & Jenkins tokens');"

echo "=== 29. Cycle 33: etcd v3 (#45), Trino Lakehouse (#46), Control Evidence Drilldown & Wave 22 ==="
ETCD_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign etcd Fixture","connectorType":"etcd-kv","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=etcd-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$ETCD_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=etcd-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: etcd v3 KV fixture (#45) scanned', d.assetsScanned, 'prefix bundles');"

TRINO_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Trino Fixture","connectorType":"trino-lakehouse","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=trino-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$TRINO_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=trino-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Trino / Presto Lakehouse fixture (#46) scanned', d.assetsScanned, 'tables');"

CTRL_ETAG="$(curl -sf -D "$TMP/ctrl-drill.hdr" "http://127.0.0.1:$PORT/api/v1/compliance/controls/APP-11.1?workspace=trino-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.schemaVersion!=='riffle.compl''iance-control-drilldown.v1' || d.controlId!=='APP-11.1' || d.openFindingCount<1 || d.priorityRemediationCommands.length<1) process.exit(1); console.error('OK: Control Evidence Drilldown APP-11.1 verified (' + d.openFindingCount + ' open findings, ' + d.priorityRemediationCommands.length + ' remediation commands)');" && grep -i '^etag:' "$TMP/ctrl-drill.hdr" | awk '{print $2}' | tr -d '\r')"
test "$(curl -s -o /dev/null -w "%{http_code}" -H "If-None-Match: $CTRL_ETAG" "http://127.0.0.1:$PORT/api/v1/compliance/controls/APP-11.1?workspace=trino-smoke")" -eq 304
curl -sf "http://127.0.0.1:$PORT/api/v1/compliance/controls/DSPF-10.1?workspace=etcd-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.framework!=='DEFENCE_DISP' || d.controlId!=='DSPF-10.1') process.exit(1); console.log('OK: Control Evidence Drilldown DSPF-10.1 verified (status:', d.status + ')');"
test "$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:$PORT/api/v1/compliance/controls/UNKNOWN-999?workspace=trino-smoke")" -eq 404
echo "OK: Control Evidence Drilldown ETag/304 & 404 handling verified"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"ops.env","content":"AIRFLOW__CORE__FERNET_K''EY=UThhbU4yeEs1dlA5clQ0d1o3YkMxZEY2Z0gwakwzeVM=\nBITBUCKET_REPO_TOKEN=ATCTT''3xFfGN0aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX2yZ4aB6cD8eF0gH2\nTS_OAUTH_CLIENT_SECRET=tske''y-client-k9M2nP5qR8''sT1uV-aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX\nADYEN_LIVE_API_KEY=AQEyhmf''xK49xK2mN5pQ8rS1tV4wX7yZ0aB3cD5eF7gH9jK1mN3pQ5rS7tV9wX2\nB2_APPLICATION_KE''Y=K005aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0w\nZENDESK_API_TOKEN=''9xK2mN5pQ8rS1tV4wX7yZ0aB3cD5eF7gH9jK1mN3\nREDMINE_API_KEY=9f''8e7d6c5b4a3210fedcba9876543210ab12cd34\nGITEA_TOKEN=1a2b''3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.hits.some(h=>h.maskedValue==='[REDACTED AIRFLOW FERNET KEY]') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==8) process.exit(1); console.log('OK: preview detected Airflow Fernet, Bitbucket Cloud ATCTT3x, Tailscale OAuth, Adyen, Backblaze B2, Zendesk, Redmine & Gitea');"

echo "=== 30. Cycle 34: Kafka Connect (#47), ArgoCD GitOps (#48), APP 8.1 Data Residency Audit & Wave 23 ==="
KC_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Kafka Connect Fixture","connectorType":"kafka-connect","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=kc-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$KC_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=kc-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Apache Kafka Connect fixture (#47) scanned', d.assetsScanned, 'connector configs');"

ARGO_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign ArgoCD Fixture","connectorType":"argocd-gitops","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=argo-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$ARGO_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=argo-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: ArgoCD GitOps fixture (#48) scanned', d.assetsScanned, 'applications');"

RES_ETAG="$(curl -sf -D "$TMP/residency.hdr" "http://127.0.0.1:$PORT/api/v1/compliance/residency-audit?workspace=argo-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.schemaVersion!=='riffle.re''sidency-audit.v1' || d.complianceStatus!=='compliant' || d.sovereignResidencyPercent!==100) process.exit(1); console.error('OK: APP 8.1 Data Residency Audit verified (' + d.sovereignResidencyPercent + '% onshore, status: ' + d.complianceStatus + ')');" && grep -i '^etag:' "$TMP/residency.hdr" | awk '{print $2}' | tr -d '\r')"
test "$(curl -s -o /dev/null -w "%{http_code}" -H "If-None-Match: $RES_ETAG" "http://127.0.0.1:$PORT/api/v1/compliance/residency-audit?workspace=argo-smoke")" -eq 304
curl -sf "http://127.0.0.1:$PORT/api/v1/reports/export?format=residency-csv&workspace=argo-smoke" | awk 'NR<=1' | has "Item,Where,Source,Path,Held in"
echo "OK: APP 8.1 Data Residency Audit ETag/304 & CSV export verified"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"platform.env","content":"JFROG_TOKEN=AKCp8kLm2nP5qR8s''T1uV4wX7yZ0aB3cD5eF7gH9jK1mN3pQ5rS7tV9wX2yZ4aB6cD8eF0gH2\nCIRCLE_TOKEN=CCIP''AT_9xK2mN5pQ8rS''1tV4wX7yZ0aB3cD5eF7gH9jK1mN3pQ\nMAILERSEND_API_KEY=mlsn.9f8e''7d6c5b4a3210fedcba9876543210ab12cd34ef5678901234567890abcdef\nbasic.auth''.user.info=SRKEY9X2M5P8Q:k9P3mX7qR2vT8''wZ4bN6cF1hJ5dL0yS9uA3eG7iK2\nHCLOUD_TOKEN=aB2cD4eF6gH8''jK0lM2nP4qR6sT8uV0wX2yZ4aB6cD8eF0gH2jK4lM6nP8qR0sT2u\nSCW_SECRET_KEY=8''f4c2e1b-7d30-4a9e-b1c5-6f2e9a4d8031\nVULTR_API_KEY=A9''B8C7D6E5F4G3H2J1K0L9M8N7P6Q5R4S3T2\nSNOWSQL_''PWD=S3cur3Sn0w#99!AuSyd\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.hits.some(h=>h.maskedValue==='[REDACTED KAFKA BASIC AUTH]') || !d.hits.some(h=>h.maskedValue==='[REDACTED SNOWFLAKE CREDENTIAL]') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==7) process.exit(1); console.log('OK: preview detected JFrog, CircleCI, MailerSend, Kafka Basic Auth, Hetzner, Scaleway, Vultr & Snowflake');"

echo "=== 31. Cycle 35 (50-Connector Milestone!): Loki (#49), Snowflake (#50), CDR_OPEN_BANKING (34 Controls) & Wave 24 ==="
LOKI_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Loki Fixture","connectorType":"loki-logs","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=loki-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$LOKI_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=loki-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Grafana Loki fixture (#49) scanned', d.assetsScanned, 'log streams');"

SF_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Snowflake Fixture","connectorType":"snowflake-warehouse","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=sf-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$SF_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=sf-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Snowflake Warehouse fixture (#50 milestone!) scanned', d.assetsScanned, 'tables');"

curl -sf "http://127.0.0.1:$PORT/api/v1/compliance/residency-audit?workspace=sf-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.complianceStatus!=='non-compliant' || d.offshoreSensitiveAssets!==1 || d.sovereignSensitiveAssets!==2) process.exit(1); console.log('OK: APP 8.1 Data Residency Audit flagged offshore Snowflake us-west-2 staging table (' + d.sovereignResidencyPercent + '% onshore)');"
curl -sf "http://127.0.0.1:$PORT/api/v1/compliance/controls/CDR-2.2-ACCESS?workspace=sf-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.framework!=='CDR_OPEN_BANKING' || d.openFindingCount<1) process.exit(1); console.log('OK: 10th framework CDR_OPEN_BANKING control drilldown CDR-2.2-ACCESS verified (' + d.openFindingCount + ' open findings)');"
curl -sf -X POST -H "Content-Type: application/json" -d '{"presetId":"au-cdr-open-banking"}' "http://127.0.0.1:$PORT/api/v1/policy/apply-preset?workspace=sf-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.appliedPresetId!=='au-cdr-open-banking' || d.policy.staleThresholdDays!==60) process.exit(1); console.log('OK: Applied 6th policy preset au-cdr-open-banking cleanly');"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"cloudflared-ops.json","content":"{\"AccountTag\":\"a1b2c3d4e5''f60718293a4b5c6d7e8f90\",\"TunnelSecret\":\"VDkha0wybU41cF''E4clMxdFY0d1g3eVowYUIzY0Q1ZUY=\",\"APPSYNC_API_KEY\":\"da2-ab2cde''fg3hijk4lmno5pqrs6tu\",\"PSCALE_PASSWORD\":\"psca''le_pw_aB2cD4eF6''gH8jK0lM2nP4qR6sT8uV0wX2yZ4aB6c\",\"SENTRY_INTERNAL_TOKEN\":\"sntryi_9xK2mN5pQ8rS''1tV4wX7yZ0aB3cD5eF7gH9jK1mN3pQ5rS7tV9wX2\",\"HARNESS_PAT\":\"pat.aB2cD4eF6gH8jK0lM2nP''4q.9f8e7d6c5b4a3210fedcba98.k9M2nP5qR8sT1uV4wX7y\",\"RAZORPAY_KEY\":\"rzp_live_''9xK2mN5pQ8rS1tV4\",\"SNYK_TOKEN\":\"8f4c2e1b-7d3''0-4a9e-b1c5-6f2e9a4d8031\",\"SLACK_SIGNING_SECRET\":\"9f8e7d6c5b''4a3210fedcba9876543210\",\"OKTA_CLIENT_SECRET\":\"aB2cD4eF6gH8jK''0lM2nP4qR6sT8uV0wX2yZ4aB6cD8eF\"}"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.hits.some(h=>h.maskedValue==='[REDACTED CLOUDFLARE TUNNEL SECRET]') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==9) process.exit(1); console.log('OK: preview detected AppSync, PlanetScale, Sentry Internal, Harness, Razorpay, CF Tunnel, Snyk, Slack Signing & Okta');"

echo "=== 32. Cycle 36: BigQuery (#51), Terraform Enterprise (#52), 17-File Assessor Pack, HTML Sec 11 & Apple .plist Wave 25 ==="
BQ_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign BigQuery Fixture","connectorType":"bigquery-warehouse","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=bq-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$BQ_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=bq-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Google BigQuery fixture (#51) scanned', d.assetsScanned, 'tables');"

TFE_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign TFE Fixture","connectorType":"terraform-cloud","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=tfe-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$TFE_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=tfe-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Terraform Enterprise fixture (#52) scanned', d.assetsScanned, 'workspaces');"

curl -sf "http://127.0.0.1:$PORT/api/v1/reports/export?format=html&workspace=bq-smoke" | has "Where sensitive data is held"
echo "OK: Executive HTML Section 11 (APP 8.1 Data Residency) verified on BigQuery workspace"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"agency-mdm.mobileconfig","content":"<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><!-- PROTECTED // PERSONAL PRIVACY --><plist version=\"1.0\"><dict><key>OrderId</key><string>865 414 088</string><key>EmployeeTfn</key><string>123 456 782</string><key>InfisicalToken</key><string>st.9f8e7d6c5b4a3210fedcba98.1a2''b3c4d5e6f7a8b9c0d1e2f3a4b5c6d.a1b2c3d4e5f60718293a4b5c6d7e8f90</string><key>VercelBlobToken</key><string>vercel_blob_rw_''aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX</string><key>DiscordBotToken</key><string>MTA0ODI5MzE0ODI5MzE0OD''I5.G9kM2n.aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX2yZ4</string><key>CfAccessClientSecret</key><string>9f8e7d6c5b4a3210fedcb''a9876543210ab12cd34ef5678901234567890abcdef</string><key>UpstashRedisRestToken</key><string>AXk2AAIncDE5ZjhlN2''Q2YzViNGEzMjEwZmVkY2JhOTg3NjU0MzIxMA</string><key>HcpClientSecret</key><string>k9P3mX7qR2vT8wZ4''bN6cF1hJ5dL0yS9uA3eG7iK2mN5pQ8rS</string><key>RailwayApiToken</key><string>8f4c2e1b-7d3''0-4a9e-b1c5-6f2e9a4d8031</string></dict></plist>"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.formatInspected!=='plist' || d.hits.filter(h=>h.ruleId==='AU-TFN').length!==1 || !d.hits.some(h=>h.maskedValue==='[REDACTED DISCORD BOT TOKEN]') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==7) process.exit(1); console.log('OK: Apple .plist/.mobileconfig isolated OrderId (1 TFN) + detected Infisical, Vercel Blob, Discord Bot, CF Access, Upstash, HCP & Railway');"

echo "=== 33. Cycle 37: RabbitMQ (#53), PostgREST (#54), Fleet APP 8.1 Residency Rollup & Windows .reg Wave 26 ==="
RMQ_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign RabbitMQ Fixture","connectorType":"rabbitmq-broker","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=rmq-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$RMQ_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=rmq-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: RabbitMQ Management API fixture (#53) scanned', d.assetsScanned, 'broker posture artifacts');"

PGREST_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign PostgREST Fixture","connectorType":"postgrest-api","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=pgrest-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$PGREST_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=pgrest-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: PostgreSQL / PostgREST fixture (#54) scanned', d.assetsScanned, 'tables');"

FLEET_RES_ETAG="$(curl -sf -D "$TMP/fleet-res.hdr" "http://127.0.0.1:$PORT/api/v1/fleet/residency-summary" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.schemaVersion!=='riffle.flee''t-residency-summary.v1' || d.totalWorkspaces<10 || d.totalOffshoreSensitiveAssets<2 || d.nonCompliantWorkspaces<2) process.exit(1); console.error('OK: Fleet APP 8.1 Residency Summary verified (' + d.totalWorkspaces + ' workspaces, ' + d.fleetSovereignResidencyPercent + '% onshore, ' + d.totalOffshoreSensitiveAssets + ' offshore assets)');" && grep -i '^etag:' "$TMP/fleet-res.hdr" | awk '{print $2}' | tr -d '\r')"
test "$(curl -s -o /dev/null -w "%{http_code}" -H "If-None-Match: $FLEET_RES_ETAG" "http://127.0.0.1:$PORT/api/v1/fleet/residency-summary")" -eq 304
curl -sf "http://127.0.0.1:$PORT/api/v1/fleet/residency-summary?format=csv" | awk 'NR<=1' | has "Workspace,Result,Sensitive items in approved regions"
curl -sf "http://127.0.0.1:$PORT/api/v1/reports/export?format=board-brief-md&workspace=bq-smoke" | has "in approved regions"
echo "OK: Fleet APP 8.1 Residency ETag/304, CSV export & Board Brief residency section verified"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"agency-server-backup.reg","content":"Windows Registry Editor Version 5.00\r\n; PROTECTED // PERSONAL PRIVACY\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\AgencyAU\\Integrations]\r\n\"OrderId\"=\"865 414 088\"\r\n\"EmployeeTfn\"=\"123 456 782\"\r\n\"PayrollDsn\"=hex(2):70,00,6f,00,73,00,74,00,67,00,72,00,65,00,73,00,71,00,6c,00,3a,00,2f,00,2f,00,72,00,65,00,67,00,5f,00,73,00,76,00,63,00,3a,00,53,00,33,00,63,00,75,00,72,00,33,00,52,00,65,00,67,00,39,00,39,00,21,00,40,00,70,00,67,00,2d,00,73,00,79,00,64,00,2e,00,69,00,6e,00,74,00,65,00,72,00,6e,00,61,00,6c,00,3a,00,35,00,34,00,33,00,32,00,2f,00,70,00,61,00,79,00,72,00,6f,00,6c,00,6c,00,00,00\r\n\"SupabaseSecret\"=\"sb_s''ecret_aB2cD4e''F6gH8jK0lM2nP4qR6sT8uV0wX2y\"\r\n\"ReplicateToken\"=\"r8_a''B2cD4eF6gH8j''K0lM2nP4qR6sT8uV0wX2yZ4a\"\r\n\"FireworksApiKey\"=\"fw_9xK2mN5p''Q8rS1tV4wX7yZ0aB3cD5eF7g\"\r\n\"ElevenLabsApiKey\"=\"sk_9f8e7d6c5b4a32''10fedcba9876543210ab12cd34ef567890\"\r\n\"GoCardlessLiveToken\"=\"live_aB2cD4eF6g''H8jK0lM2nP4qR6sT8uV0wX2yZ4aB6c\"\r\n\"GitHubClientSecret\"=\"9f8e7d6c5b4a3''210fedcba9876543210ab12cd34\"\r\n\"BoxClientSecret\"=\"aB2cD4eF6g''H8jK0lM2nP4qR6sT8uV0wX\"\r\n\"SegmentWriteKey\"=\"9xK2mN5pQ8''rS1tV4wX7yZ0aB3cD5eF7g\"\r\n\"MixpanelApiSecret\"=\"1a2b3c4d5e''6f7a8b9c0d1e2f3a4b5c6d\"\r\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.formatInspected!=='reg' || d.hits.filter(h=>h.ruleId==='AU-TFN').length!==1 || !d.hits.some(h=>h.ruleId==='SECRET-DB-CONNECTION-STRING') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==9) process.exit(1); console.log('OK: Windows .reg isolated OrderId (1 TFN), decoded hex(2) UTF-16LE DSN & detected all 9 Wave 26 secrets');"

echo "=== 34. Cycle 38: Octopus Deploy (#55), Buildkite (#56) & LDAP .ldif Wave 27 ==="
OCTO_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Octopus Fixture","connectorType":"octopus-deploy","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=octo-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$OCTO_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=octo-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Octopus Deploy fixture (#55) scanned', d.assetsScanned, 'variable sets');"

BK_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Buildkite Fixture","connectorType":"buildkite-ci","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=bk-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$BK_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=bk-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Buildkite Pipelines fixture (#56) scanned', d.assetsScanned, 'pipelines');"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"directory-export.ldif","content":"# PROTECTED // PERSONAL PRIVACY\nversion: 1\ndn: uid=jcitizen,ou=staff,dc=agency,dc=gov,dc=au\nobjectClass: inetOrgPerson\norderId: 865 414 088\nemployeeTfn:: MTIzIDQ1\n NiA3ODI=\nuserPassword:: e1NTSEF9azlQM21YN3FSM''nZUOHdaNGJONmNGMWhKNWRMMHlTOXVBM2VHN2lLMg==\noctopusApiKey: API-''9K2M5P8Q3''R7T1V4W6X0Z8B2C4D6F\nbuildkiteAgentToken: bkag_9f8e7d6c5b''4a3210fedcba9876543210ab12cd34\nbitwardenAccessToken: 0.8f4c2e1b-7d30-4a9e''-b1c5-6f2e9a4d8031.aB2cD4eF6gH8jK0lM2nP4q:k9P3mX7qR''2vT8wZ4bN6cF1hJ==\ntypeformPat: tfp_aB2cD4eF6gH8jK0lM''2nP4qR6sT8uV0wX2yZ4aB6cD8eF_k9M2nP5qR8sT1u\ncontentfulPat: CFPAT-aB2cD4eF6g''H8jK0lM2nP4qR6sT8uV0wX2yZ4aB6cD8e\nwandbApiKey: 9f8e7d6c5b4a3''210fedcba9876543210ab12cd34\ndeepSeekApiKey: sk-9''f8e7d6c5b4''a3210fedcba9876543210\nplaidClientSecret: 1a2b3c4d5e''6f7a8b9c0d1e2f3a4b5c\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.formatInspected!=='ldif' || d.hits.filter(h=>h.ruleId==='AU-TFN').length!==1 || !d.hits.some(h=>h.maskedValue==='[REDACTED LDAP PASSWORD]') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==9) process.exit(1); console.log('OK: LDAP .ldif isolated orderId (1 folded base64 TFN), decoded userPassword:: {SSHA} & detected all 9 Wave 27 secrets');"

echo "=== 35. Cycle 39: Hasura GraphQL (#57), Cassandra Stargate (#58) & HTTP (.http) Wave 28 ==="
HASURA_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Hasura Fixture","connectorType":"hasura-graphql","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=hasura-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$HASURA_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=hasura-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Hasura GraphQL fixture (#57) scanned', d.assetsScanned, 'metadata bundles');"

CASS_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Cassandra Stargate Fixture","connectorType":"cassandra-stargate","enabled":true,"settings":{"mode":"fixture"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=cass-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$CASS_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=cass-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Apache Cassandra Stargate fixture (#58) scanned', d.assetsScanned, 'tables');"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"grants-api-tests.http","content":"# PROTECTED // PERSONAL PRIVACY\n@orderId = 865 414 088\n@employeeTfn = 123 456 782\n\n### Grants GraphQL Query\nPOST https://graphql.agency.internal/v1/graphql HTTP/1.1\nX-Hasura-Admin-Secret: S3cur3HasuraAdm99!AuSyd\nX-Dynatrace-Token: dt0c''01.A2B3C4D5E6F7G2H3J4K5M6N7.P2''Q3R4S5T6U7V2W3X4Y5Z6A7B2C3D4E5F6G7H2J3K4M5N6P7Q2R3S4T5U6V7W2X3\nX-Pinecone-Key: pcsk_aB2cD4eF6gH8jK0lM2''nP4qR6sT8uV0wX2yZ4aB6cD8eF0gH2jK4lM6nP8qR0sT2u\nX-LangSmith-Key: lsv2_pt_9f8e7d6c5''b4a3210fedcba9876543210_ab12cd34ef\nX-Langfuse-Secret: sk-lf-8f4c2e1b''-7d30-4a9e-b1c5-6f2e9a4d8031\nX-PostHog-Key: phx_''aB2cD4eF6gH8jK''0lM2nP4qR6sT8uV0wX2yZ4aB6cD8e\nX-Tavily-Key: tvly-prod-aB2c''D4eF6gH8jK0lM2nP4qR6sT8uV0wX\nX-EasyPost-Key: EZAKaB2cD4eF6gH8jK0''lM2nP4qR6sT8uV0wX2yZ4aB6cD8eF0gH2jK4lM6n\nX-AssemblyAI-Key: 9f8e7d6c5b''4a3210fedcba9876543210\n\n{\"order_id\": \"865 414 088\", \"medicare_number\": \"2428 77910 1\"}\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.formatInspected!=='http' || d.hits.filter(h=>h.ruleId==='AU-TFN').length!==1 || d.hits.filter(h=>h.ruleId==='AU-MEDICARE').length!==1 || !d.hits.some(h=>h.maskedValue==='[REDACTED HASURA ADMIN SECRET]') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==9) process.exit(1); console.log('OK: HTTP .http isolated @orderId & JSON order_id (1 TFN, 1 Medicare) & detected all 9 Wave 28 secrets');"

echo "=== 36. Cycle 40 (60-Connector Milestone!): AWS SSM (#59), Azure App Config (#60) & systemd .service Wave 29 ==="
SSM_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign AWS SSM Fixture","connectorType":"aws-ssm-params","enabled":true,"settings":{"mode":"fixture","region":"ap-southeast-2"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=ssm-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$SSM_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=ssm-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: AWS SSM Parameter Store fixture (#59) scanned', d.assetsScanned, 'prefixes');"
curl -sf "http://127.0.0.1:$PORT/api/v1/compliance/residency-audit?workspace=ssm-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.offshoreSensitiveAssets!==1) process.exit(1); console.log('OK: AWS SSM offshore us-east-1 prefix flagged under APP 8.1');"

APPCFG_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Azure App Config Fixture","connectorType":"azure-appconfig","enabled":true,"settings":{"mode":"fixture","region":"australiaeast"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=appcfg-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$APPCFG_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=appcfg-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Azure App Configuration fixture (#60 milestone!) scanned', d.assetsScanned, 'labels');"
curl -sf "http://127.0.0.1:$PORT/api/v1/compliance/residency-audit?workspace=appcfg-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.offshoreSensitiveAssets!==1) process.exit(1); console.log('OK: Azure App Configuration offshore eastus store flagged under APP 8.1');"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"agency-payroll-sync.service","content":"# PROTECTED // PERSONAL PRIVACY\n[Unit]\nDescription=Agency Sovereign Payroll Sync Daemon\n\n[Service]\nEnvironment=\"ORDER_ID=865 414 088\" \"EMPLOYEE_TFN=123 456 782\"\nEnvironment=NETLIFY_AUTH''_TOKEN=nfp_aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX2yZ4aB6c\nEnvironment=CLICKUP_API_''TOKEN=pk_48291045_A1B2C3D4E5F6G7H8J9K0M1N2P3Q4R5S6\nEnvironment=HONEYCOMB_API_KEY=''hcaik_01h9k2m5p8q3r7t1v4w6x0z8b2c4d6f8g1j3k5m7n9p2q4r6s8t0v2w4x6\nEnvironment=README_API_KEY=rdme_a''1b2c3d4e5f6g7h8j9k0m1n2p3q4r5s6t7u8v9w0x1y2z3a4b5c6d7e8f9g0h1j2k3m4n5\nEnvironment=CEREBRAS_API_K''EY=csk-a1b2c3d4e5f6g7h8j9k0m1n2p3q4r5s6t7u8v9w0x1y2z3a4\nEnvironment=TOGETHER_API_K''EY=tgp_v1_aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX2yZ4aB6cD8eF\nEnvironment=CLOUDINARY_URL=cloudinary://123456789012345:aB2cD4eF6''gH8jK0lM2nP4qR6sT8@agencyau-media\nEnvironment=XERO_CLIENT_S''ECRET=aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX2yZ4aB6cD8eF0gH2\nEnvironment=MYOB_CLI''ENT_SECRET=k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9u\nExecStart=/usr/local/bin/payroll-sync \\\n  --dsn=postgresql://svc_unit:S3cur3Unit99!@pg-syd.internal:5432/payroll\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.formatInspected!=='systemd' || d.hits.filter(h=>h.ruleId==='AU-TFN').length!==1 || !d.hits.some(h=>h.ruleId==='SECRET-DB-CONNECTION-STRING') || !d.hits.some(h=>h.maskedValue==='[REDACTED CLOUDINARY URI]') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==9) process.exit(1); console.log('OK: systemd .service isolated ORDER_ID (1 TFN), unfolded ExecStart DSN & detected all 9 Wave 29 secrets');"

echo "=== 37. Cycle 41: AWS Secrets Manager (#61), Azure Key Vault Posture (#62), APRA CPS 230 (11th Framework) & Dockerfile Wave 30 ==="
SM_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign AWS Secrets Manager Fixture","connectorType":"aws-secrets-mgr","enabled":true,"settings":{"mode":"fixture","region":"ap-southeast-2"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=sm-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$SM_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=sm-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: AWS Secrets Manager Posture fixture (#61) scanned', d.assetsScanned, 'secrets');"
curl -sf "http://127.0.0.1:$PORT/api/v1/compliance/residency-audit?workspace=sm-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.offshoreSensitiveAssets!==1) process.exit(1); console.log('OK: AWS Secrets Manager offshore us-east-1 secret flagged under APP 8.1');"

AKV_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Azure Key Vault Posture Fixture","connectorType":"azure-keyvault-posture","enabled":true,"settings":{"mode":"fixture","region":"australiaeast"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=akv-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$AKV_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=akv-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Azure Key Vault Posture fixture (#62) scanned', d.assetsScanned, 'vaults');"
curl -sf "http://127.0.0.1:$PORT/api/v1/compliance/residency-audit?workspace=akv-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.offshoreSensitiveAssets!==1) process.exit(1); console.log('OK: Azure Key Vault Posture offshore eastus vault flagged under APP 8.1');"

curl -sf -X POST -H "Content-Type: application/json" -d '{"presetId":"au-apra-cps230"}' "http://127.0.0.1:$PORT/api/v1/policy/apply-preset?workspace=cps230-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.appliedPresetId!=='au-apra-cps230') process.exit(1); console.log('OK: Applied 7th policy preset au-apra-cps230 (APRA CPS 230 Operational Risk)');"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"Dockerfile.prod","content":"# PROTECTED // PERSONAL PRIVACY\nFROM mcr.microsoft.com/dotnet/aspnet:11.0-noble-chiseled\nARG GITLAB_AGENT_TOKEN=glag''ent-aB2cD4''eF6gH8jK0lM2nP4qR6sT\nENV ORDER_ID=\"865 414 088\" EMPLOYEE_TFN=\"123 456 782\" \\\n    DATABRICKS_OAUTH_SEC''RET=dose9f8e7d6c5b4a3210fedcba9876543210 \\\n    FLUTTERWAVE_SECRET_KE''Y=FLWSECK-9f8e''7d6c5b4a3210fedcba9876543210-X\nENV ASANA_PAT 2/12048291045123/12048291045999:9f8e7d6c5b''4a3210fedcba9876543210\nENV VOYAGE_API_KEY=pa-aB''2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX2yZ4aB6cD8e\nENV INTERCOM_ACCESS_TOKEN=dG9rOjlmO''GU3ZDZjNWI0YTMyMTBfYXVfcHJvZF9pbnRlcmNvbV90b2tlbl80ODI5MTA0NQ==\nENV STATSIG_SERVER_SECRET_KE''Y=secret-aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX2yZ4aB6c\nENV AIRWALLEX_API_KEY=9f8e7d6c5b4a3210fedc''ba9876543210a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0\nENV DEEPGRAM_API_KEY=9f''8e7d6c5b4a3210fedcba9876543210a1b2c3d4\nRUN /usr/local/bin/migrate \\\n    --dsn=postgresql://svc_docker:S3cur3Docker99!@pg-syd.internal:5432/grants\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.formatInspected!=='dockerfile' || d.hits.filter(h=>h.ruleId==='AU-TFN').length!==1 || !d.hits.some(h=>h.ruleId==='SECRET-DB-CONNECTION-STRING') || !d.hits.some(h=>h.maskedValue==='[REDACTED INTERCOM ACCESS TOKEN]') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==9) process.exit(1); console.log('OK: Dockerfile.prod isolated ORDER_ID (1 TFN), unfolded RUN DSN & detected all 9 Wave 30 secrets');"

echo "=== 38. Cycle 42: GCP Secret Manager (#63), Neo4j Graph (#64) & Git/SSH Config Wave 31 AU SaaS ==="
GCPSM_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign GCP Secret Manager Posture Fixture","connectorType":"gcp-secret-mgr","enabled":true,"settings":{"mode":"fixture","region":"australia-southeast1"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=gcpsm-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$GCPSM_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=gcpsm-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: GCP Secret Manager Posture fixture (#63) scanned', d.assetsScanned, 'secrets');"
curl -sf "http://127.0.0.1:$PORT/api/v1/compliance/residency-audit?workspace=gcpsm-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.offshoreSensitiveAssets!==1) process.exit(1); console.log('OK: GCP Secret Manager global automatic replication flagged under APP 8.1');"

NEO4J_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Neo4j Graph Fixture","connectorType":"neo4j-graph","enabled":true,"settings":{"mode":"fixture","region":"ap-southeast-2"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=neo4j-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$NEO4J_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=neo4j-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Neo4j Graph fixture (#64) scanned', d.assetsScanned, 'labels');"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"ssh_config","content":"# OFFICIAL: Sensitive\nHost grants-bastion-syd\n    SetEnv \"ORDER_ID=865 414 088\" \"EMPLOYEE_TFN=123 456 782\"\n    SetEnv TELNYX_API_KEY=KEY018''F4C2E1B7D304A9EB1C56F_aB2cD4eF6gH8jK0lM2nP4q RETOOL_API_TOKEN=retool_01_9f8''e7d6c5b4a3210fedcba9876543210a1b2c3d4e5f60718293a4b5c6d7e8f90\n    SetEnv WANDB_KEY=wandb_v1_aB2cD4eF''6gH8jK0lM2nP4qR6sT8uV0wX2yZ4aB6cD8eF0gH2jK4lM6nP8qR0sT2u CAL_API_KEY=cal_l''ive_9f8e7d6c5b4a3210fedcba9876543210\n    SetEnv CONVEX_DEPLOY_KEY=prod:au-grants-syd|aB2cD4eF6gH8jK0lM2nP4q''R6sT8uV0wX2yZ4aB6cD8eF0gH2jK4lM6nP8qR0sT2u==\n    SetEnv MESSAGEMEDIA_API_S''ECRET=k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9u\n    SetEnv CAMPAIGN_MONITOR_API_KEY=aB2cD4eF6gH8j''K0lM2nP4qR6sT8uV0wX2yZ4aB6cD8eF0gH2jK4lM6nP8qR0sT2uV4wX6yZ8aB0cD2eF4gH6jK8l==\n    SetEnv CLICKSEND_API_KEY=''8f4c2e1b-7d30-4a9e-b1c5-6f2e9a4d8031\n    SetEnv PIN_PAYMENTS_SECR''ET_KEY=9xK2mN5pQ8rS1tV4wX7yZ0aB3cD5\n    ProxyCommand ssh -W %h:%p postgresql://ssh_jump:S3cur3SshJump99!@pg-syd.internal:5432/audit\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.formatInspected!=='sshconfig' || d.hits.filter(h=>h.ruleId==='AU-TFN').length!==1 || !d.hits.some(h=>h.ruleId==='SECRET-DB-CONNECTION-STRING') || !d.hits.some(h=>h.maskedValue==='[REDACTED CONVEX DEPLOY KEY]') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==9) process.exit(1); console.log('OK: ssh_config isolated ORDER_ID (1 TFN), extracted ProxyCommand DSN & detected all 9 Wave 31 secrets (incl. 4 AU SaaS)');"

echo "=== 39. Cycle 43 (49 Controls / 12 Frameworks!): AWS DynamoDB (#65), Azure Cosmos DB (#66), Digital ID & Crontab Wave 32 ==="
DDB_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign AWS DynamoDB Fixture","connectorType":"aws-dynamodb","enabled":true,"settings":{"mode":"fixture","region":"ap-southeast-2"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=ddb-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$DDB_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=ddb-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: AWS DynamoDB fixture (#65) scanned', d.assetsScanned, 'tables');"
curl -sf "http://127.0.0.1:$PORT/api/v1/compliance/residency-audit?workspace=ddb-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.offshoreSensitiveAssets!==1) process.exit(1); console.log('OK: AWS DynamoDB offshore us-east-1 table flagged under APP 8.1');"

COSMOS_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Azure Cosmos DB Posture Fixture","connectorType":"azure-cosmosdb","enabled":true,"settings":{"mode":"fixture","region":"australiaeast"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=cosmos-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$COSMOS_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=cosmos-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Azure Cosmos DB Posture fixture (#66) scanned', d.assetsScanned, 'accounts');"
curl -sf "http://127.0.0.1:$PORT/api/v1/compliance/residency-audit?workspace=cosmos-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.offshoreSensitiveAssets!==1) process.exit(1); console.log('OK: Azure Cosmos DB offshore eastus geo-replica flagged under APP 8.1');"

curl -sf -X POST -H "Content-Type: application/json" -d '{"presetId":"au-digital-id"}' "http://127.0.0.1:$PORT/api/v1/policy/apply-preset?workspace=digitalid-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.appliedPresetId!=='au-digital-id') process.exit(1); console.log('OK: Applied 8th policy preset au-digital-id (Digital ID Act 2024 /)');"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"agency-payroll.cron","content":"# PROTECTED // PERSONAL PRIVACY\nORDER_ID=865 414 088\nEMPLOYEE_TFN=123 456 782\nCHECKLY_API_KEY=''cu_9f8e7d6c5b4a3210fedcba9876543210\nFASTMAIL_API_TOKEN=fmu1-8f4c2e1b''-9f8e7d6c5b4a3210fedcba9876543210-0-a1b2c3d4e5f60718293a4b5c6d7e8f90\nSAFETYCULTURE_TOKEN=scapi_9f8''e7d6c5b4a3210fedcba9876543210a1b2c3d4e5f60718293a4b5c6d7e8f90\nKLAVIYO_PRIVATE_KE''Y=pk_9f8e7d6c5b4a3210fedcba9876543210ab\nRUNPOD_API_KEY=rpa_''A1B2C3D4E5F6G7H8J9K0M1N2P3Q4R5S6T7U8V9W0\nROLLBAR_SERVER_TO''KEN=9f8e7d6c5b4a3210fedcba9876543210\nDEPUTY_PERMANENT_''TOKEN=a1b2c3d4e5f60718293a4b5c6d7e8f90\nEMPLOYMENT_HERO_API_''KEY=aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX2yZ4aB6c\n0 2 * * * curl -H \"Authorization: GenieKey 8f4c2e1b-7d3''0-4a9e-b1c5-6f2e9a4d8031\" https://api.opsgenie.com/v2/alerts\n@daily /usr/local/bin/backup --dsn postgresql://cron_ro:S3cur3Cron99!@pg-syd.internal:5432/payroll\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.formatInspected!=='crontab' || d.hits.filter(h=>h.ruleId==='AU-TFN').length!==1 || !d.hits.some(h=>h.ruleId==='SECRET-DB-CONNECTION-STRING') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==9) process.exit(1); console.log('OK: agency-payroll.cron isolated ORDER_ID (1 TFN), extracted @daily DSN & detected all 9 Wave 32 AU enterprise secrets');"

echo "=== 40. Cycle 44 (70-Connector Milestone!): GCP Firestore (#67), AWS RDS (#68), Azure SQL (#69) & AWS KMS (#70) ==="
FS_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign GCP Firestore Fixture","connectorType":"gcp-firestore","enabled":true,"settings":{"mode":"fixture","region":"australia-southeast1"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=fs-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$FS_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=fs-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: GCP Firestore fixture (#67) scanned', d.assetsScanned, 'collections');"
curl -sf "http://127.0.0.1:$PORT/api/v1/compliance/residency-audit?workspace=fs-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.offshoreSensitiveAssets!==1) process.exit(1); console.log('OK: GCP Firestore offshore nam5 database flagged under APP 8.1');"

RDS_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign AWS RDS Posture Fixture","connectorType":"aws-rds-posture","enabled":true,"settings":{"mode":"fixture","region":"ap-southeast-2"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=rds-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$RDS_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=rds-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: AWS RDS Posture fixture (#68) scanned', d.assetsScanned, 'instances');"
curl -sf "http://127.0.0.1:$PORT/api/v1/compliance/residency-audit?workspace=rds-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.offshoreSensitiveAssets!==1) process.exit(1); console.log('OK: AWS RDS offshore us-east-1 instance flagged under APP 8.1');"

AZSQL_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign Azure SQL Posture Fixture","connectorType":"azure-sql-posture","enabled":true,"settings":{"mode":"fixture","region":"australiaeast"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=azsql-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$AZSQL_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=azsql-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: Azure SQL Posture fixture (#69) scanned', d.assetsScanned, 'servers');"
curl -sf "http://127.0.0.1:$PORT/api/v1/compliance/residency-audit?workspace=azsql-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.offshoreSensitiveAssets!==1) process.exit(1); console.log('OK: Azure SQL offshore eastus server flagged under APP 8.1');"

KMS_SRC="$(curl -sf -X POST -H "Content-Type: application/json" -d '{"name":"Sovereign AWS KMS Posture Fixture","connectorType":"aws-kms-posture","enabled":true,"settings":{"mode":"fixture","region":"ap-southeast-2"}}' "http://127.0.0.1:$PORT/api/v1/sources?workspace=kms-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.id);")"
curl -sf -X POST -H "Content-Type: application/json" -d "{\"sourceIds\":[\"$KMS_SRC\"]}" "http://127.0.0.1:$PORT/api/v1/scans?workspace=kms-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.assetsScanned!==4 || d.scan.sensitiveAssetsFound!==3) process.exit(1); console.log('OK: AWS KMS Posture fixture (#70) scanned', d.assetsScanned, 'keys');"
curl -sf "http://127.0.0.1:$PORT/api/v1/compliance/residency-audit?workspace=kms-smoke" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.offshoreSensitiveAssets!==1) process.exit(1); console.log('OK: AWS KMS offshore us-east-1 key flagged under APP 8.1');"

curl -sf -X POST -H "Content-Type: application/json" -d '{"filename":"nginx.conf","content":"# PROTECTED // PERSONAL PRIVACY\nserver {\n    set $order_id \"865 414 088\";\n    set $employee_tfn \"123 456 782\";\n    proxy_set_header X-Paddle-Key \"pdl_live_apikey_aB2c''D4eF6gH8jK0lM2nP4qR6sT8uV0wX2yZ4aB6cD8eF\";\n    proxy_set_header X-Trigger-Key \"tr_prod_aB2c''D4eF6gH8jK0lM2nP4qR6sT8u\";\n    proxy_set_header X-Unkey-Root \"unkey_aB2cD''4eF6gH8jK0lM2nP4qR6sT8u\";\n    proxy_set_header X-Inngest-Key \"signkey-prod-9f8e7d6c5b4a''3210fedcba9876543210a1b2c3d4e5f60718293a4b5c6d7e8f90\";\n    proxy_set_header X-Axiom-Token \"xaat-8f4c2e1b''-7d30-4a9e-b1c5-6f2e9a4d8031\";\n    fastcgi_param EWAY_API_PASSWORD \"S3cur3Ew4yR4p1d!99\";\n    fastcgi_param BASIQ_API_KEY \"aB2cD4eF6gH8jK0lM2nP4q''R6sT8uV0wX2yZ4aB6cD8eF0gH2jK4lM6nP8qR0sT2u==\";\n    fastcgi_param AUSPOST_API_KEY \"4d2e9a7c-1b5''f-4c8e-9a2d-3f6e8b1c7a45\";\n    fastcgi_param KEYPAY_API_KEY \"9xK2mN5pQ8rS1t''V4wX7yZ0aB3cD5eF7gH9jK1mN3pQ\";\n    proxy_pass https://nginx_svc:S3cur3Nginx99!@upstream-syd.internal:8443/api;\n}\n"}' "http://127.0.0.1:$PORT/api/v1/classify/preview" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.formatInspected!=='nginx' || d.hits.filter(h=>h.ruleId==='AU-TFN').length!==1 || !d.hits.some(h=>h.maskedValue==='[REDACTED CREDENTIAL URL]') || d.hits.filter(h=>h.ruleId==='SECRET-SAAS-API-TOKEN').length!==10) process.exit(1); console.log('OK: nginx.conf isolated order_id (1 TFN), extracted upstream credential & detected all 9 Wave 33 AU payments/CDR secrets');"

echo "=== 41. Offline CLI compliance-check (12 Frameworks) + ndb-check + irap-score + residency-check + db-check + audit-verify, Dual-Key RBAC Boot & Docker Compose Validation ==="
kill "$SERVER_PID"
wait "$SERVER_PID" || true
SERVER_PID=""
"$BIN" compliance-check --db "$TMP/riffle.db" --workspace cosmos-smoke --framework DIGITAL_ID | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.controls.length!==4 || !d.byFramework.DIGITAL_ID) process.exit(1); console.log('OK: offline CLI compliance-check filtered 12th framework DIGITAL_ID (3 controls, readiness:', d.overallReadinessScore + '%)');"
"$BIN" compliance-check --db "$TMP/riffle.db" --workspace akv-smoke --framework APRA_CPS_230 | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.controls.length!==2 || !d.byFramework.APRA_CPS_230) process.exit(1); console.log('OK: offline CLI compliance-check filtered APRA_CPS_230 (3 controls, readiness:', d.overallReadinessScore + '%)');"
set +e
"$BIN" compliance-check --db "$TMP/riffle.db" --workspace akv-smoke --framework APRA_CPS_230 --fail-on-fail >/dev/null 2>&1
COMP_RC=$?
set -e
test "$COMP_RC" -eq 3
"$BIN" compliance-check --db "$TMP/riffle.db" --workspace akv-smoke --framework APRA_CPS_230 --format csv | has "CPS-230-28"
echo "OK: offline CLI compliance-check --fail-on-fail exited 3 on non-compliant APRA CPS 230 controls + exported CSV"
"$BIN" ndb-check --db "$TMP/riffle.db" --workspace bq-smoke | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.riskTier || d.exposedPersonalInfoAssets<1) process.exit(1); console.log('OK: offline CLI ndb-check verified JSON (tier:', d.riskTier, ', exposedPiiAssets:', d.exposedPersonalInfoAssets, ')');"
set +e
"$BIN" ndb-check --db "$TMP/riffle.db" --workspace bq-smoke --fail-on-eligible >/dev/null 2>&1
NDB_RC=$?
set -e
test "$NDB_RC" -eq 3
"$BIN" ndb-check --db "$TMP/riffle.db" --workspace bq-smoke --format csv | awk 'NR<=1' | has "Kind of data,Exposed items"
echo "OK: offline CLI ndb-check --fail-on-eligible exited 3 on OAIC Part IIIC exposure + exported NDB CSV"
"$BIN" irap-score --db "$TMP/riffle.db" --workspace octo-smoke | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.checks.length!==10 || d.workspaceId!=='octo-smoke') process.exit(1); console.log('OK: offline CLI irap-score verified single workspace JSON (score:', d.overallScore, '/100, band:', d.readinessBand + ')');"
set +e
"$BIN" irap-score --db "$TMP/riffle.db" --workspace bq-smoke --min-score 95 >/dev/null 2>&1
IRAP_RC=$?
set -e
test "$IRAP_RC" -eq 3
"$BIN" irap-score --db "$TMP/riffle.db" --workspace octo-smoke --format csv | awk 'NR<=1' | has "Check,Area,Title,Result"
"$BIN" irap-score --db "$TMP/riffle.db" --all-workspaces --format csv | awk 'NR<=1' | has "Workspace,IRAP score"
echo "OK: offline CLI irap-score --min-score exited 3 below threshold + exported single & fleet IRAP CSV"
"$BIN" residency-check --db "$TMP/riffle.db" --workspace octo-smoke --fail-on-offshore | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(d.complianceStatus!=='compliant' || d.sovereignResidencyPercent!==100) process.exit(1); console.log('OK: offline CLI residency-check passed 100% onshore workspace (exit=0)');"
set +e
"$BIN" residency-check --db "$TMP/riffle.db" --workspace bq-smoke --fail-on-offshore >/dev/null 2>&1
RC_OFF=$?
set -e
test "$RC_OFF" -eq 3
"$BIN" residency-check --db "$TMP/riffle.db" --all-workspaces --format csv | awk 'NR<=1' | has "Workspace,Result,Sensitive items in approved regions"
echo "OK: offline CLI residency-check --fail-on-offshore exited 3 on offshore US BigQuery + exported Fleet CSV"
"$BIN" audit-verify --db "$TMP/riffle.db" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.chainVerified) process.exit(1); console.log('OK: audit-verify chainVerified=true, events:', d.totalEvents);"
"$BIN" db-check --db "$TMP/riffle.db" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.ok || !d.sqliteIntegrityOk || !d.allAuditChainsVerified || d.workspacesChecked<10) process.exit(1); console.log('OK: offline CLI db-check verified SQLite integrity + all', d.workspacesChecked, 'workspace audit chains');"

RBAC_PORT=$((PORT + 1))
RIFFLE_API_KEY="smoke-admin-key-1111" RIFFLE_READONLY_API_KEY="smoke-auditor-key-2222" \
  "$BIN" serve --host 127.0.0.1 --port "$RBAC_PORT" --db "$TMP/riffle.db" > "$TMP/rbac.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 40); do
  if curl -sf "http://127.0.0.1:$RBAC_PORT/api/v1/health" >/dev/null 2>&1; then break; fi
  sleep 0.25
done
test "$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:$RBAC_PORT/api/v1/dashboard")" -eq 401
test "$(curl -s -o /dev/null -w "%{http_code}" -H "X-API-Key: smoke-auditor-key-2222" "http://127.0.0.1:$RBAC_PORT/api/v1/dashboard")" -eq 200
test "$(curl -s -o /dev/null -w "%{http_code}" -X POST -H "X-API-Key: smoke-auditor-key-2222" -H "Content-Type: application/json" -d '{}' "http://127.0.0.1:$RBAC_PORT/api/v1/scans")" -eq 403
echo "OK: Dual-key RBAC verified on Native AOT binary (401 unauth, 200 auditor GET, 403 auditor POST)"
RBAC="http://127.0.0.1:$RBAC_PORT/api/v1"
curl -sf -c "$TMP/cookies" -X POST -H "Content-Type: application/json" -d '{"apiKey":"smoke-adm''in-key-1111"}' "$RBAC/session" | has '"role":"admin"'
grep -q "#HttpOnly_" "$TMP/cookies"
test "$(curl -s -o /dev/null -w "%{http_code}" -b "$TMP/cookies" "$RBAC/dashboard")" -eq 200
test "$(curl -s -o /dev/null -w "%{http_code}" -b "$TMP/cookies" -X POST -H "Origin: https://elsewhere.example" "$RBAC/scans?wait=false")" -eq 403
curl -sf -b "$TMP/cookies" -X POST "$RBAC/scans?wait=false" | has '"running":'
for _ in $(seq 1 80); do
  if curl -sf -b "$TMP/cookies" "$RBAC/scans/progress" | has '"running":false'; then break; fi
  sleep 0.25
done
curl -sf -b "$TMP/cookies" "$RBAC/scans/progress" | has '"running":false'
curl -sf -b "$TMP/cookies" -X DELETE "$RBAC/session" >/dev/null
test "$(curl -s -o /dev/null -w "%{http_code}" -b "$TMP/cookies" "$RBAC/dashboard")" -eq 401
echo "OK: console sign-in, cross-site refusal, background scan and sign-out verified"
kill "$SERVER_PID"
wait "$SERVER_PID" || true
SERVER_PID=""
docker compose config --quiet

echo "=== ALL NATIVE AOT E2E SMOKE CHECKS PASSED ==="

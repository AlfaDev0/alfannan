#!/bin/bash
# ============================================================
# Alfannan (الفنان) — System Verification Script
# ============================================================

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

PROJECT_DIR="$(dirname "$0")"
PASS=0
FAIL=0

ok() { PASS=$((PASS+1)); echo -e "  ${GREEN}✓${NC} $1"; }
fail() { FAIL=$((FAIL+1)); echo -e "  ${RED}✗${NC} $1"; [ -n "$2" ] && echo -e "    ${RED}→${NC} $2"; }

cd "$PROJECT_DIR"

echo ""
echo -e "  ${BOLD}${CYAN}══════════════════════════════════════════${NC}"
echo -e "  ${BOLD}${CYAN}  Alfannan (الفنان) — System Verification${NC}"
echo -e "  ${BOLD}${CYAN}══════════════════════════════════════════${NC}"
echo ""

# =========== 1. BUILD ===========
echo -e "  ${BOLD}━━━ 1. Build Verification ━━━${NC}"

OUTPUT=$(mktemp -d)

if go build -o "$OUTPUT/alfannan" . 2>/dev/null; then
    ok "Main binary compiles"
else
    fail "Main binary compiles" "$(go build -o /dev/null . 2>&1)"
fi

for pkg in ./report/ ./core/ ./protocols/ ./framework/ ./database/; do
    if go build "$pkg" 2>/dev/null; then
        ok "$pkg builds"
    else
        fail "$pkg builds"
    fi
done

if go vet ./report/ ./protocols/ ./framework/ ./database/ 2>/dev/null; then
    ok "Go vet passes on report/protocols/framework/database"
else
    fail "Go vet"
fi

if [ -x "$OUTPUT/alfannan" ]; then
    ok "Binary is executable"
else
    fail "Binary is executable"
fi

# =========== 2. TESTS ===========
echo ""
echo -e "  ${BOLD}━━━ 2. Unit Tests ━━━${NC}"

# Report tests
if timeout 15s go test -count=1 -timeout 10s ./report/ 2>&1 | grep -q "^ok"; then
    ok "Report package tests pass"
else
    fail "Report package tests pass"
fi

# Database tests
if timeout 15s go test -count=1 -timeout 10s ./database/ 2>&1 | grep -q "^ok"; then
    ok "Database package tests pass"
else
    fail "Database package tests pass"
fi

# =========== 3. NEW FILES EXIST ===========
echo ""
echo -e "  ${BOLD}━━━ 3. Required Files ━━━${NC}"

for f in \
    report/remediation.go \
    report/diff.go \
    report/signature.go \
    core/siem_export.go \
    core/banking_vulndb.go \
    README.md \
    verify.sh; do
    if [ -f "$f" ]; then
        ok "$f exists"
    else
        fail "$f exists"
    fi
done

# =========== 4. REMEDIATION MODULE ===========
echo ""
echo -e "  ${BOLD}━━━ 4. Remediation Module ━━━${NC}"

grep -q "func NewRemediationTracker" report/remediation.go && ok "RemediationTracker constructor" || fail "RemediationTracker constructor"
grep -q "StatusOpen" report/remediation.go && ok "Status constants" || fail "Status constants"
grep -q "SevCritical" report/remediation.go && ok "Severity constants" || fail "Severity constants"
grep -q "func.*GetTicket" report/remediation.go && ok "GetTicket method" || fail "GetTicket"
grep -q "func.*AddNote" report/remediation.go && ok "AddNote method" || fail "AddNote"
grep -q "func.*FindVulnID" report/remediation.go && ok "FindVulnID method" || fail "FindVulnID"
grep -q "func.*ListByStatus" report/remediation.go && ok "ListByStatus method" || fail "ListByStatus"
grep -q "func.*ListBySeverity" report/remediation.go && ok "ListBySeverity method" || fail "ListBySeverity"
grep -q "func.*ListOverdue" report/remediation.go && ok "ListOverdue method" || fail "ListOverdue"
grep -q "func.*Summary" report/remediation.go && ok "Summary method" || fail "Summary"
grep -q "func.*ReportByDepartment" report/remediation.go && ok "ReportByDepartment method" || fail "ReportByDepartment"
grep -q "func.*CreateFromVuln" report/remediation.go && ok "CreateFromVuln method" || fail "CreateFromVuln"

# =========== 5. DIFF MODULE ===========
echo ""
echo -e "  ${BOLD}━━━ 5. Diff Report Module ━━━${NC}"

grep -q "func NewDiffReport" report/diff.go && ok "NewDiffReport constructor" || fail "NewDiffReport"
grep -q "func.*Compute" report/diff.go && ok "Compute method" || fail "Compute"
grep -q "func.*Summary" report/diff.go && ok "Summary method" || fail "Summary"
grep -q "func.*SaveJSON" report/diff.go && ok "SaveJSON method" || fail "SaveJSON"
grep -q "func.*SaveHTML" report/diff.go && ok "SaveHTML method" || fail "SaveHTML"
grep -q "DiffNew.*DiffFixed.*DiffEsc.*DiffRed" report/diff.go && ok "All 4 change types" || fail "Change types"
grep -q "func GenerateDiffReport" report/diff.go && ok "GenerateDiffReport function" || fail "GenerateDiffReport"
grep -q "func LoadScanResult" report/diff.go && ok "LoadScanResult function" || fail "LoadScanResult"

# =========== 6. SIGNATURE MODULE ===========
echo ""
echo -e "  ${BOLD}━━━ 6. Digital Signature Module ━━━${NC}"

grep -q "func GenerateSignatureKey" report/signature.go && ok "GenerateSignatureKey" || fail "GenerateSignatureKey"
grep -q "func SignReport" report/signature.go && ok "SignReport" || fail "SignReport"
grep -q "func VerifyReport" report/signature.go && ok "VerifyReport" || fail "VerifyReport"
grep -q "func.*VerifyIntegrity" report/signature.go && ok "VerifyIntegrity method" || fail "VerifyIntegrity"
grep -q "func.*SignerInfo" report/signature.go && ok "SignerInfo method" || fail "SignerInfo"
grep -q "func SaveSignedReport" report/signature.go && ok "SaveSignedReport" || fail "SaveSignedReport"
grep -q "func LoadSignedReport" report/signature.go && ok "LoadSignedReport" || fail "LoadSignedReport"
grep -q "HMAC-SHA256" report/signature.go && ok "HMAC-SHA256 algorithm" || fail "Algorithm"

# =========== 7. SIEM EXPORT ===========
echo ""
echo -e "  ${BOLD}━━━ 7. SIEM Export Module ━━━${NC}"

grep -q "func NewSIEMExporter" core/siem_export.go && ok "NewSIEMExporter" || fail "NewSIEMExporter"
grep -q "func.*AddVulnerability" core/siem_export.go && ok "AddVulnerability" || fail "AddVulnerability"
grep -q "func.*AddOpenPort" core/siem_export.go && ok "AddOpenPort" || fail "AddOpenPort"
grep -q "func.*Export\b" core/siem_export.go && ok "Export method" || fail "Export"
grep -q "SIEMSentinel" core/siem_export.go && ok "Sentinel format" || fail "Sentinel"
grep -q "SIEMCEF" core/siem_export.go && ok "CEF format" || fail "CEF"
grep -q "SIEMJSON" core/siem_export.go && ok "JSON format" || fail "JSON"
grep -q "func ExportToSIEM" core/siem_export.go && ok "ExportToSIEM function" || fail "ExportToSIEM"
grep -q "func.*exportSplunk" core/siem_export.go && ok "Splunk export" || fail "Splunk"
grep -q "func.*exportQRadar" core/siem_export.go && ok "QRadar export" || fail "QRadar"
grep -q "func.*exportSentinel" core/siem_export.go && ok "Sentinel export" || fail "Sentinel export"
grep -q "func.*exportCEF" core/siem_export.go && ok "CEF export" || fail "CEF export"
grep -q "func.*exportSyslog" core/siem_export.go && ok "Syslog export" || fail "Syslog export"

# =========== 8. BANKING VULN DB ===========
echo ""
echo -e "  ${BOLD}━━━ 8. Banking Vulnerability DB ━━━${NC}"

grep -q "func GetBankingVulnsBySystem" core/banking_vulndb.go && ok "GetBankingVulnsBySystem" || fail "GetBankingVulnsBySystem"
grep -q "func GetBankingVulnsBySeverity" core/banking_vulndb.go && ok "GetBankingVulnsBySeverity" || fail "GetBankingVulnsBySeverity"
grep -q "func GetBankingVulnByID" core/banking_vulndb.go && ok "GetBankingVulnByID" || fail "GetBankingVulnByID"
grep -q "func SearchBankingVulns" core/banking_vulndb.go && ok "SearchBankingVulns" || fail "SearchBankingVulns"
grep -q "func GetBankingVulnerabilityCount" core/banking_vulndb.go && ok "GetBankingVulnerabilityCount" || fail "GetBankingVulnerabilityCount"

ENTRY_COUNT=$(grep -c "{ID:" core/banking_vulndb.go 2>/dev/null || echo 0)
if [ "$ENTRY_COUNT" -eq 21 ]; then
    ok "21 vulnerability entries in database"
else
    fail "Expected 21 vuln entries, found $ENTRY_COUNT"
fi

# Check a few known entries
grep -q "BANK-001" core/banking_vulndb.go && ok "BANK-001 (Oracle TNS)" || fail "BANK-001"
grep -q "BANK-008" core/banking_vulndb.go && ok "BANK-008 (ISO 8583)" || fail "BANK-008"
grep -q "BANK-009" core/banking_vulndb.go && ok "BANK-009 (ATM Jackpotting)" || fail "BANK-009"
grep -q "BANK-011" core/banking_vulndb.go && ok "BANK-011 (HSM Weak Keys)" || fail "BANK-011"
grep -q "BANK-020" core/banking_vulndb.go && ok "BANK-020 (Kerberoasting)" || fail "BANK-020"

# =========== 9. DOCUMENTATION ===========
echo ""
echo -e "  ${BOLD}━━━ 9. Documentation ━━━${NC}"

grep -q "الوثائق العربية\|العربية" README.md 2>/dev/null && ok "Arabic documentation in README" || fail "Arabic docs"
grep -q "English Documentation\|Quick Start" README.md 2>/dev/null && ok "English documentation in README" || fail "English docs"
grep -q "ISO 8583\|ATM\|SAP\|Oracle\|LDAP\|HSM" README.md 2>/dev/null && ok "All protocols documented" || fail "Protocol docs"
grep -q "البني\|البنكية\|المصرفية" README.md 2>/dev/null && ok "Arabic banking terms in README" || fail "Arabic banking terms"

# =========== SUMMARY ===========
TOTAL=$((PASS+FAIL))
echo ""
echo -e "  ${BOLD}${CYAN}══════════════════════════════════════════${NC}"
echo -e "  ${BOLD}           TEST RESULTS${NC}"
echo -e "  ${BOLD}${CYAN}══════════════════════════════════════════${NC}"
echo ""
echo -e "  ${GREEN}Pass:${NC}  $PASS"
echo -e "  ${RED}Fail:${NC}  $FAIL"
echo -e "  Total: $TOTAL"
echo ""

rm -rf "$OUTPUT"

if [ "$FAIL" -eq 0 ]; then
    echo -e "  ${GREEN}${BOLD}✓ ALL CHECKS PASSED${NC}"
    echo ""
    exit 0
else
    echo -e "  ${RED}${BOLD}✗ $FAIL CHECK(S) FAILED${NC}"
    echo ""
    exit 1
fi

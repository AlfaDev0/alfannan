package scanner

import (
	"fmt"
	"net"
	"strings"
)

type EmailSecurityResult struct {
	Domain string `json:"domain"`
	SPF    *SPFRecord `json:"spf,omitempty"`
	DKIM   *DKIMRecord `json:"dkim,omitempty"`
	DMARC  *DMARCRecord `json:"dmarc,omitempty"`
	Score  int    `json:"score"`
	Issues []string `json:"issues,omitempty"`
}

type SPFRecord struct {
	Raw    string   `json:"raw"`
	All    string   `json:"all,omitempty"`
	Includes []string `json:"includes,omitempty"`
	Exists     bool     `json:"has_exists"`
	HasHardFail bool    `json:"has_hard_fail"`
	HasRedirect bool    `json:"has_redirect"`
	Valid      bool     `json:"valid"`
}

type DKIMRecord struct {
	Raw  string `json:"raw"`
	Key  string `json:"key,omitempty"`
	Hash string `json:"hash,omitempty"`
	Valid bool  `json:"valid"`
}

type DMARCRecord struct {
	Raw    string `json:"raw"`
	Policy string `json:"policy,omitempty"`
	RUA    string `json:"rua,omitempty"`
	RUF    string `json:"ruf,omitempty"`
	Pct    string `json:"pct,omitempty"`
	Valid  bool   `json:"valid"`
}

func CheckEmailSecurity(domain string) *EmailSecurityResult {
	result := &EmailSecurityResult{Domain: domain}

	result.SPF = checkSPF(domain)
	result.DMARC = checkDMARC(domain)
	result.DKIM = checkDKIM(domain)

	score := 100
	var issues []string

	if result.SPF == nil || !result.SPF.Valid {
		score -= 30
		issues = append(issues, "Missing or invalid SPF record")
	} else if result.SPF.All != "-all" {
		score -= 15
		issues = append(issues, "SPF soft fail (~all) instead of hard fail (-all)")
	}

	if result.DMARC == nil || !result.DMARC.Valid {
		score -= 30
		issues = append(issues, "Missing DMARC record")
	} else {
		policy := strings.ToLower(result.DMARC.Policy)
		if policy == "none" {
			score -= 15
			issues = append(issues, "DMARC policy is 'none' (no protection)")
		} else if policy == "quarantine" {
			score -= 5
		}
		if result.DMARC.RUA == "" {
			score -= 5
			issues = append(issues, "DMARC lacks RUA (reporting) address")
		}
	}

	if result.DKIM == nil || !result.DKIM.Valid {
		score -= 15
		issues = append(issues, "DKIM not configured or invalid")
	}

	if score < 0 {
		score = 0
	}
	result.Score = score
	result.Issues = issues

	return result
}

func checkSPF(domain string) *SPFRecord {
	txtRecords, err := net.LookupTXT(domain)
	if err != nil {
		return nil
	}

	for _, txt := range txtRecords {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(txt)), "V=SPF1") {
			record := &SPFRecord{Raw: txt, Valid: true}
			parts := strings.Fields(txt)

			for _, part := range parts {
				p := strings.ToLower(part)
				if p == "-all" {
					record.All = "-all"
					record.HasHardFail = true
				} else if p == "~all" || p == "?all" {
					record.All = p
				} else if strings.HasPrefix(p, "include:") {
					record.Includes = append(record.Includes, strings.TrimPrefix(p, "include:"))
				} else if p == "exists" || strings.HasPrefix(p, "exists:") {
					record.Exists = true
				} else if strings.HasPrefix(p, "redirect=") {
					record.HasRedirect = true
				}
			}
			return record
		}
	}
	return nil
}

func checkDKIM(domain string) *DKIMRecord {
	selectors := []string{"google", "default", "dkim", "mail", "selector1", "selector2", "s1", "s2", "k1", "k2"}

	for _, sel := range selectors {
		d := fmt.Sprintf("%s._domainkey.%s", sel, domain)
		txtRecords, err := net.LookupTXT(d)
		if err != nil {
			continue
		}
		for _, txt := range txtRecords {
			if strings.Contains(strings.ToUpper(txt), "V=DKIM1") || strings.HasPrefix(strings.ToLower(txt), "k=") {
				record := &DKIMRecord{Raw: txt, Key: sel, Valid: true}
				for _, part := range strings.Fields(txt) {
					if strings.HasPrefix(strings.ToLower(part), "h=") {
						record.Hash = strings.TrimPrefix(part, "h=")
					}
				}
				return record
			}
		}
	}
	return nil
}

func checkDMARC(domain string) *DMARCRecord {
	d := fmt.Sprintf("_dmarc.%s", domain)
	txtRecords, err := net.LookupTXT(d)
	if err != nil {
		return nil
	}

	for _, txt := range txtRecords {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(txt)), "V=DMARC1") {
			record := &DMARCRecord{Raw: txt, Valid: true}
			parts := strings.Split(txt, ";")
			for _, part := range parts {
				part = strings.TrimSpace(part)
				p := strings.ToLower(part)
				switch {
				case strings.HasPrefix(p, "p="):
					record.Policy = strings.TrimPrefix(part, "p=")
				case strings.HasPrefix(p, "rua="):
					record.RUA = strings.TrimPrefix(part, "rua=")
				case strings.HasPrefix(p, "ruf="):
					record.RUF = strings.TrimPrefix(part, "ruf=")
				case strings.HasPrefix(p, "pct="):
					record.Pct = strings.TrimPrefix(part, "pct=")
				}
			}
			return record
		}
	}
	return nil
}

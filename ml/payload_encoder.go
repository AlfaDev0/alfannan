package ml

import (
	"strings"
	"unicode"
)

const NumFeatures = 50

func extractFeatures(payload string) []float64 {
	features := make([]float64, NumFeatures)

	features[0] = float64(len(payload)) / 1000.0

	specialCount := 0
	upperCount := 0
	digitCount := 0
	encodedCount := 0
	for _, ch := range payload {
		if strings.ContainsRune("'\"<>(){}=;&|`$\\!@#%%^*~+", ch) {
			specialCount++
		}
		if unicode.IsUpper(ch) {
			upperCount++
		}
		if unicode.IsDigit(ch) {
			digitCount++
		}
	}
	features[1] = float64(specialCount) / 50.0
	features[2] = float64(upperCount) / 50.0
	features[3] = float64(digitCount) / 50.0

	features[4] = boolToFloat(strings.Contains(payload, "'"))
	features[5] = boolToFloat(strings.Contains(payload, "\""))
	features[6] = boolToFloat(strings.Contains(payload, "/*") && strings.Contains(payload, "*/"))
	features[7] = boolToFloat(strings.Contains(payload, "\n") || strings.Contains(payload, "\r") || strings.Contains(payload, "%0a") || strings.Contains(payload, "%0d"))
	features[8] = boolToFloat(strings.Contains(payload, "\\u") || strings.Contains(payload, "%u"))
	features[9] = boolToFloat(strings.Contains(payload, "\\x") || strings.HasPrefix(payload, "%") && strings.Contains(payload, "%2"))
	features[10] = boolToFloat(strings.Contains(payload, "base64") || strings.Contains(payload, "Base64"))

	for _, ch := range payload {
		if ch == '%' {
			encodedCount++
		}
	}
	features[11] = float64(encodedCount) / 50.0

	features[12] = boolToFloat(strings.Contains(payload, "UNION") || strings.Contains(payload, "union"))
	features[13] = boolToFloat(strings.Contains(payload, "<script") || strings.Contains(payload, "<Script"))
	features[14] = boolToFloat(strings.Contains(payload, "alert") || strings.Contains(payload, "prompt") || strings.Contains(payload, "confirm"))
	features[15] = boolToFloat(strings.Contains(payload, "onerror") || strings.Contains(payload, "onError"))
	features[16] = boolToFloat(strings.Contains(payload, "onload") || strings.Contains(payload, "onLoad"))
	features[17] = boolToFloat(strings.Contains(payload, "src=") || strings.Contains(payload, "SRC="))
	features[18] = boolToFloat(strings.Contains(payload, "<iframe") || strings.Contains(payload, "<IFRAME"))
	features[19] = boolToFloat(strings.Contains(payload, "<svg") || strings.Contains(payload, "<SVG"))

	features[20] = boolToFloat(strings.Contains(payload, "SELECT") || strings.Contains(payload, "select"))
	features[21] = boolToFloat(strings.Contains(payload, "FROM") || strings.Contains(payload, "from"))
	features[22] = boolToFloat(strings.Contains(payload, "WHERE") || strings.Contains(payload, "where"))
	features[23] = boolToFloat(strings.Contains(payload, "DROP") || strings.Contains(payload, "drop"))
	features[24] = boolToFloat(strings.Contains(payload, "INSERT") || strings.Contains(payload, "insert"))
	features[25] = boolToFloat(strings.Contains(payload, "DELETE") || strings.Contains(payload, "delete"))
	features[26] = boolToFloat(strings.Contains(payload, "EXEC") || strings.Contains(payload, "exec") || strings.Contains(payload, "xp_"))
	features[27] = boolToFloat(strings.Contains(payload, "OR ") || strings.Contains(payload, "or "))
	features[28] = boolToFloat(strings.Contains(payload, "AND ") || strings.Contains(payload, "and "))
	features[29] = boolToFloat(strings.Contains(payload, "--") || strings.Contains(payload, "#") || strings.Contains(payload, "/*"))

	features[30] = boolToFloat(strings.Contains(payload, "${") || strings.Contains(payload, "#{") || strings.Contains(payload, "{{"))
	features[31] = boolToFloat(strings.Contains(payload, "../") || strings.Contains(payload, "..\\") || strings.Contains(payload, "%2e%2e"))
	features[32] = boolToFloat(strings.Contains(payload, "/etc/") || strings.Contains(payload, "/passwd") || strings.Contains(payload, "boot.ini"))
	features[33] = boolToFloat(strings.Contains(payload, "\\x00") || strings.Contains(payload, "%00"))
	features[34] = boolToFloat(strings.Contains(payload, "+ADw-") || strings.Contains(payload, "+ACI-"))
	features[35] = boolToFloat(strings.Contains(payload, "javascript:") || strings.Contains(payload, "data:"))
	features[36] = boolToFloat(strings.Contains(payload, "document.cookie") || strings.Contains(payload, "window.location"))
	features[37] = boolToFloat(strings.Contains(payload, "jndi") || strings.Contains(payload, "ldap://") || strings.Contains(payload, "rmi://"))
	features[38] = boolToFloat(strings.Contains(payload, "cookie") || strings.Contains(payload, "Cookie"))
	features[39] = boolToFloat(strings.Contains(payload, "<") && strings.Contains(payload, ">"))

	features[40] = boolToFloat(strings.Contains(payload, "1=1") || strings.Contains(payload, "2=2"))
	features[41] = boolToFloat(strings.Contains(payload, "' OR ") || strings.Contains(payload, "'or ") || strings.Contains(payload, "'||"))
	features[42] = boolToFloat(strings.Contains(payload, "@@") || strings.Contains(payload, "@@version"))
	features[43] = boolToFloat(strings.Contains(payload, "INTO") || strings.Contains(payload, "into"))
	features[44] = boolToFloat(strings.Contains(payload, "FILE") || strings.Contains(payload, "file") || strings.Contains(payload, "INFILE"))
	features[45] = boolToFloat(strings.Contains(payload, "BENCHMARK") || strings.Contains(payload, "SLEEP") || strings.Contains(payload, "WAITFOR") || strings.Contains(payload, "pg_sleep"))
	features[46] = boolToFloat(strings.Contains(payload, "CONVERT") || strings.Contains(payload, "CAST") || strings.Contains(payload, "CHAR("))
	features[47] = boolToFloat(strings.Contains(payload, "/*!") || strings.Contains(payload, "*/") && strings.Contains(payload, "!"))
	features[48] = boolToFloat(strings.Contains(payload, "ADMIN") || strings.Contains(payload, "admin") || strings.Contains(payload, "root"))
	features[49] = boolToFloat(strings.Contains(payload, "%25") || strings.Contains(payload, "%254") || strings.Contains(payload, "%%"))

	return features
}

func boolToFloat(b bool) float64 {
	if b {
		return 1.0
	}
	return 0.0
}

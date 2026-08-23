package scanner

import (
	"encoding/base64"
	"fmt"
	"math/rand"
	"strings"
	"time"
)

var evRng = rand.New(rand.NewSource(time.Now().UnixNano()))

type EvasionMode int

const (
	EvNone            EvasionMode = iota
	EvDoubleURLEncode
	EvMixedCase
	EvCommentInjection
	EvUnicodeNormalize
	EvWhitespaceObfuscation
	EvBase64Wrap
	EvHTMLEncode
	EvRandom
)

var evasionLabels = map[EvasionMode]string{
	EvDoubleURLEncode:      "double_url_encode",
	EvMixedCase:            "mixed_case",
	EvCommentInjection:     "comment_injection",
	EvUnicodeNormalize:     "unicode_normalize",
	EvWhitespaceObfuscation: "whitespace",
	EvBase64Wrap:           "base64_wrap",
	EvHTMLEncode:           "html_encode",
	EvRandom:               "random_pick",
}

func Obfuscate(payload string, mode EvasionMode) string {
	switch mode {
	case EvDoubleURLEncode:
		return ObfuscateDoubleURLEncode(payload)
	case EvMixedCase:
		return ObfuscateMixedCase(payload)
	case EvCommentInjection:
		return ObfuscateCommentInjection(payload)
	case EvUnicodeNormalize:
		return ObfuscateUnicode(payload)
	case EvWhitespaceObfuscation:
		return ObfuscateWhitespace(payload)
	case EvBase64Wrap:
		return ObfuscateBase64(payload)
	case EvHTMLEncode:
		return ObfuscateHTMLEntity(payload)
	case EvRandom:
		modes := []EvasionMode{
			EvDoubleURLEncode, EvMixedCase, EvCommentInjection,
			EvUnicodeNormalize, EvWhitespaceObfuscation, EvBase64Wrap,
		}
		return Obfuscate(payload, modes[evRng.Intn(len(modes))])
	default:
		return payload
	}
}

func ObfuscateLabel(mode EvasionMode) string {
	if label, ok := evasionLabels[mode]; ok {
		return label
	}
	return "none"
}

// DoubleURLEncode: encodes special chars as %25XX (double URL encoding)
func ObfuscateDoubleURLEncode(payload string) string {
	// Characters that should be URL-encoded in SQLi context
	encode := func(c rune) bool {
		return c < 32 || c > 126 || c == '\'' || c == '"' ||
			c == ' ' || c == '-' || c == '#' || c == '%' ||
			c == '=' || c == '(' || c == ')'
	}

	// First pass: single URL encode
	var first strings.Builder
	for _, c := range payload {
		if encode(c) {
			first.WriteString(fmt.Sprintf("%%%02X", c))
		} else {
			first.WriteRune(c)
		}
	}

	// Second pass: encode % as %25
	result := strings.ReplaceAll(first.String(), "%", "%25")
	return result
}

// MixedCase: random case for SQL keywords and letters
func ObfuscateMixedCase(payload string) string {
	keywords := []string{"select", "union", "from", "where", "or", "and",
		"sleep", "benchmark", "insert", "update", "delete", "drop",
		"exec", "order", "by", "having", "group", "into", "values",
		"alter", "create", "declare", "set", "exec", "execute",
		"pg_sleep", "dbms_lock", "waitfor", "delay", "load_file",
		"into", "outfile", "dumpfile", "information_schema",
	}

	result := payload
	lowerResult := strings.ToLower(result)
	for _, kw := range keywords {
		idx := strings.Index(lowerResult, kw)
		if idx >= 0 {
			mangled := obfuscateWordCase(result[idx : idx+len(kw)])
			// Remove the matched segment to avoid re-matching
			result = result[:idx] + mangled + result[idx+len(kw):]
			lowerResult = strings.ToLower(result)
		}
	}
	return result
}

func obfuscateWordCase(word string) string {
	// Guarantee at least one character changes case
	var out strings.Builder
	changed := false
	for i, c := range word {
		if !changed && i == len(word)-1 {
			// Last char: force opposite case
			if c >= 'a' && c <= 'z' {
				out.WriteRune(c - 32)
			} else if c >= 'A' && c <= 'Z' {
				out.WriteRune(c + 32)
			} else {
				out.WriteRune(c)
			}
			changed = true
		} else if evRng.Intn(2) == 0 {
			out.WriteRune(c)
		} else {
			if c >= 'a' && c <= 'z' {
				out.WriteRune(c - 32)
				changed = true
			} else if c >= 'A' && c <= 'Z' {
				out.WriteRune(c + 32)
				changed = true
			} else {
				out.WriteRune(c)
			}
		}
	}
	return out.String()
}

// CommentInjection: inserts SQL comments /**/ between tokens
func ObfuscateCommentInjection(payload string) string {
	comments := []string{"/**/", "/*!*/", "/*!00000*/", "/*!50000*/"}
	result := payload
	// Insert between every word boundary
	words := strings.Fields(result)
	if len(words) <= 1 {
		return result
	}
	var out []string
	for _, w := range words {
		comment := comments[evRng.Intn(len(comments))]
		out = append(out, w+comment)
	}
	return strings.Join(out, " ")
}

// Unicode: certain characters replaced with unicode variants
func ObfuscateUnicode(payload string) string {
	replacements := map[rune]string{
		'a': "\\u0061", 'e': "\\u0065", 'i': "\\u0069",
		'o': "\\u006f", 'u': "\\u0075", 's': "\\u0073",
		'l': "\\u006c", 't': "\\u0074", 'r': "\\u0072",
		' ': "\\u0020", '\'': "\\u0027", '=': "\\u003d",
	}
	var out strings.Builder
	for _, c := range payload {
		if rep, ok := replacements[c]; ok && evRng.Intn(3) == 0 {
			out.WriteString(rep)
		} else {
			out.WriteRune(c)
		}
	}
	return out.String()
}

// Whitespace: replaces spaces with alternatives
func ObfuscateWhitespace(payload string) string {
	alts := []string{"/**/", "/*!*/", "+", "%20", "%09", "%0a"}
	result := payload
	// Replace SQL keyword boundaries
	keywords := []string{"select", "union", "from", "where", "or", "and",
		"sleep", "by", "order", "having", "group", "into", "values"}
	for _, kw := range keywords {
		space := alts[evRng.Intn(len(alts))]
		repl := kw + space
		if strings.Contains(strings.ToLower(result), kw+" ") {
			result = strings.Replace(result, kw+" ", repl+" ", 1)
		}
	}
	return result
}

// Base64: wraps payload in SQL decode-then-execute (MySQL-specific)
func ObfuscateBase64(payload string) string {
	encoded := base64.StdEncoding.EncodeToString([]byte(payload))
	return fmt.Sprintf("FROM_BASE64('%s')", encoded)
}

// HTMLEncode: encodes < > & ' " as HTML entities
func ObfuscateHTMLEntity(payload string) string {
	replacements := map[rune]string{
		'<': "&#60;", '>': "&#62;", '&': "&#38;",
		'\'': "&#39;", '"': "&#34;",
	}
	var out strings.Builder
	for _, c := range payload {
		if rep, ok := replacements[c]; ok && evRng.Intn(2) == 0 {
			out.WriteString(rep)
		} else {
			out.WriteRune(c)
		}
	}
	return out.String()
}

// ObfuscateApply applies a random evasion to each payload in a batch
func ObfuscateApply(payloads []string) ([]string, []EvasionMode) {
	var out []string
	var modes []EvasionMode
	for _, p := range payloads {
		mode := EvasionMode(1 + evRng.Intn(7))
		out = append(out, Obfuscate(p, mode))
		modes = append(modes, mode)
	}
	return out, modes
}

// ObfuscateCycle returns all evasions of a single payload (for deep testing)
func ObfuscateCycle(payload string) map[EvasionMode]string {
	result := make(map[EvasionMode]string)
	for mode := EvDoubleURLEncode; mode <= EvHTMLEncode; mode++ {
		result[mode] = Obfuscate(payload, mode)
	}
	return result
}

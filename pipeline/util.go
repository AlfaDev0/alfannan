package pipeline

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strings"
)

func bold(s string) string { return "\033[1m" + s + "\033[0m" }
func red(s string) string  { return "\033[91m" + s + "\033[0m" }
func green(s string) string {
	return "\033[92m" + s + "\033[0m"
}
func yellow(s string) string { return "\033[93m" + s + "\033[0m" }
func cyan(s string) string   { return "\033[96m" + s + "\033[0m" }
func dim(s string) string    { return "\033[90m" + s + "\033[0m" }
func reset() string          { return "\033[0m" }

func confirmPrompt(prompt string) bool {
	reader := bufio.NewReader(os.Stdin)
	for {
		fmt.Printf("\n  %s%s%s", bold(yellow("◆")), dim(" "+prompt+" "), bold("[Y/n]"))
		fmt.Print(": ")
		text, _ := reader.ReadString('\n')
		text = strings.TrimSpace(strings.ToLower(text))
		if text == "" || text == "y" || text == "yes" || text == "نعم" || text == "ي" {
			return true
		}
		if text == "n" || text == "no" || text == "لا" || text == "ن" || text == "s" || text == "skip" || text == "تخطي" {
			return false
		}
		if text == "q" || text == "quit" || text == "خروج" {
			fmt.Printf("\n  %s %s\n", red("■"), dim("Exiting pipeline..."))
			os.Exit(0)
		}
	}
}

type cdnResult struct {
	CDN        string
	OriginIP   string
	OriginFound bool
	Method     string
}

func discoverOrigin(domain string, timeout int) *cdnResult {
	resolvers := []string{
		fmt.Sprintf("whois.arin.net"),
	}
	_ = resolvers

	if ips, err := net.LookupIP(domain); err == nil {
		for _, ip := range ips {
			if ipv4 := ip.To4(); ipv4 != nil {
				if isCloudflareIP(ipv4.String()) {
					return &cdnResult{CDN: "Cloudflare", OriginFound: false}
				}
				return &cdnResult{CDN: "", OriginIP: ipv4.String(), OriginFound: true, Method: "direct"}
			}
		}
	}
	return nil
}

func isCloudflareIP(ip string) bool {
	knownPrefixes := []string{
		"103.21.244.", "103.22.200.", "103.31.4.", "104.16.", "104.17.",
		"108.162.", "131.0.72.", "141.101.", "162.158.", "172.64.",
		"173.245.48.", "188.114.", "190.93.", "197.234.240.", "198.41.",
	}
	for _, p := range knownPrefixes {
		if strings.HasPrefix(ip, p) {
			return true
		}
	}
	return false
}

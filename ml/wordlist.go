package ml

import (
	"bufio"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
)

type WordlistGenerator struct {
	Words      []string
	CustomPath string
}

func NewWordlistGenerator() *WordlistGenerator {
	return &WordlistGenerator{
		Words: generateWordlist(""),
	}
}

func (wg *WordlistGenerator) GenerateFuzzingWords() []string {
	words := []string{
		"admin", "login", "wp-admin", "api", "v1", "v2",
		"config", "backup", "test", "dev", "stage",
		"db", "database", "sql", "phpmyadmin",
		"swagger", "openapi", "graphql", "docs",
		".git", ".env", ".svn", ".DS_Store",
		"robots.txt", "sitemap.xml", "crossdomain.xml",
	}

	return words
}

func (wg *WordlistGenerator) GeneratePasswordList() []string {
	passwords := []string{
		"admin", "password", "123456", "12345678", "qwerty",
		"letmein", "welcome", "monkey", "dragon", "master",
		"Passw0rd", "P@ssw0rd", "Admin123", "Password123",
		"admin123", "root", "toor", "administrator",
	}

	return passwords
}

func (wg *WordlistGenerator) GenerateUsernameList() []string {
	usernames := []string{
		"admin", "administrator", "root", "user", "test",
		"guest", "info", "support", "sales", "contact",
		"manager", "operator", "service", "backup",
		"admin@", "admin@domain.com",
	}

	return usernames
}

func (wg *WordlistGenerator) GenerateSubdomainList() []string {
	subdomains := []string{
		"www", "mail", "ftp", "admin", "blog", "webmail",
		"vpn", "ssh", "api", "dev", "test", "stage",
		"prod", "portal", "secure", "auth", "sso",
		"cdn", "static", "assets", "images", "files",
		"download", "support", "help", "docs", "wiki",
		"git", "svn", "jenkins", "jira", "confluence",
		"monitor", "status", "health", "metrics", "logs",
	}

	return subdomains
}

func (wg *WordlistGenerator) LoadFromFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		word := scanner.Text()
		if word != "" && word[0] != '#' {
			wg.Words = append(wg.Words, word)
		}
	}

	return scanner.Err()
}

func (wg *WordlistGenerator) SaveToFile(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	for _, word := range wg.Words {
		fmt.Fprintln(f, word)
	}

	return nil
}

func (wg *WordlistGenerator) Shuffle() {
	rand.Shuffle(len(wg.Words), func(i, j int) {
		wg.Words[i], wg.Words[j] = wg.Words[j], wg.Words[i]
	})
}



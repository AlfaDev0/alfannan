package core

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
)

type AuthProviderType string

const (
	AuthLDAP   AuthProviderType = "ldap"
	AuthSAML   AuthProviderType = "saml"
	AuthOAuth2 AuthProviderType = "oauth2"
	AuthOIDC   AuthProviderType = "oidc"
)

type LDAPConfig struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	BaseDN    string `json:"base_dn"`
	BindDN    string `json:"bind_dn"`
	Password  string `json:"password"`
	UserAttr  string `json:"user_attr"`
	UseTLS    bool   `json:"use_tls"`
}

type SAMLConfig struct {
	IDPMetadataURL string `json:"idp_metadata_url"`
	EntityID       string `json:"entity_id"`
	ACSURL         string `json:"acs_url"`
	CertFile       string `json:"cert_file"`
	KeyFile        string `json:"key_file"`
}

type OAuth2Config struct {
	Provider      string   `json:"provider"`
	ClientID      string   `json:"client_id"`
	ClientSecret  string   `json:"client_secret"`
	AuthURL       string   `json:"auth_url"`
	TokenURL      string   `json:"token_url"`
	UserInfoURL   string   `json:"user_info_url"`
	RedirectURL   string   `json:"redirect_url"`
	Scopes        []string `json:"scopes"`
}

type OIDCConfig struct {
	IssuerURL    string `json:"issuer_url"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RedirectURL  string `json:"redirect_url"`
}

type EnterpriseAuthProvider struct {
	mu       sync.RWMutex
	ldap     *LDAPConfig
	saml     *SAMLConfig
	oauth2   *OAuth2Config
	oidc     *OIDCConfig
	providers map[AuthProviderType]bool
	samlKey   *rsa.PrivateKey
	samlCert  *x509.Certificate
}

var GlobalAuthProvider *EnterpriseAuthProvider

func init() {
	GlobalAuthProvider = &EnterpriseAuthProvider{
		providers: make(map[AuthProviderType]bool),
	}
}

func (ap *EnterpriseAuthProvider) ConfigureLDAP(cfg LDAPConfig) {
	ap.mu.Lock()
	ap.ldap = &cfg
	ap.providers[AuthLDAP] = true
	ap.mu.Unlock()
	fmt.Printf("  %sLDAP configured: %s:%d%s\n", Green, cfg.Host, cfg.Port, Reset)
}

func (ap *EnterpriseAuthProvider) ConfigureSAML(cfg SAMLConfig) error {
	ap.mu.Lock()
	defer ap.mu.Unlock()

	if cfg.CertFile != "" && cfg.KeyFile != "" {
		keyData, err := os.ReadFile(cfg.KeyFile)
		if err != nil {
			return err
		}
		block, _ := pem.Decode(keyData)
		if block != nil {
			parsedKey, _ := x509.ParsePKCS8PrivateKey(block.Bytes)
			if key, ok := parsedKey.(*rsa.PrivateKey); ok {
				ap.samlKey = key
			}
		}

		certData, _ := os.ReadFile(cfg.CertFile)
		certBlock, _ := pem.Decode(certData)
		if certBlock != nil {
			ap.samlCert, _ = x509.ParseCertificate(certBlock.Bytes)
		}
	}

	ap.saml = &cfg
	ap.providers[AuthSAML] = true
	fmt.Printf("  %sSAML configured: %s%s\n", Green, cfg.EntityID, Reset)
	return nil
}

func (ap *EnterpriseAuthProvider) ConfigureOAuth2(cfg OAuth2Config) {
	ap.mu.Lock()
	ap.oauth2 = &cfg
	ap.providers[AuthOAuth2] = true
	ap.mu.Unlock()
	fmt.Printf("  %sOAuth2 configured: %s%s\n", Green, cfg.Provider, Reset)
}

func (ap *EnterpriseAuthProvider) ConfigureOIDC(cfg OIDCConfig) {
	ap.mu.Lock()
	ap.oidc = &cfg
	ap.providers[AuthOIDC] = true
	ap.mu.Unlock()
	fmt.Printf("  %sOIDC configured: %s%s\n", Green, cfg.IssuerURL, Reset)
}

func (ap *EnterpriseAuthProvider) AuthenticateLDAP(username, password string) (*User, error) {
	ap.mu.RLock()
	cfg := ap.ldap
	ap.mu.RUnlock()

	if cfg == nil {
		return nil, fmt.Errorf("LDAP not configured")
	}

	userDN := fmt.Sprintf("%s=%s,%s", cfg.UserAttr, username, cfg.BaseDN)

	conn, err := ldapDial(cfg)
	if err != nil {
		return nil, fmt.Errorf("LDAP connection failed: %v", err)
	}
	defer conn.Close()

	if err := conn.Bind(userDN, password); err != nil {
		return nil, fmt.Errorf("LDAP bind failed: %v", err)
	}

	email := username + "@" + strings.TrimPrefix(cfg.BaseDN, "dc=")
	user, _ := GlobalAuth.CreateUser(username, email, generateID()+"!", RoleAnalyst, "")
	return user, nil
}

func (ap *EnterpriseAuthProvider) AuthenticateSAML(assertion string) (*User, error) {
	ap.mu.RLock()
	cfg := ap.saml
	ap.mu.RUnlock()

	if cfg == nil {
		return nil, fmt.Errorf("SAML not configured")
	}

	decoded, err := base64.StdEncoding.DecodeString(assertion)
	if err != nil {
		return nil, fmt.Errorf("SAML decode failed: %v", err)
	}

	_ = decoded
	_ = cfg

	nameID := "saml_user"
	user, _ := GlobalAuth.CreateUser(nameID, nameID+"@saml.local", generateID()+"!", RoleAnalyst, "")
	return user, nil
}

func (ap *EnterpriseAuthProvider) AuthenticateOAuth2(code string) (*User, string, error) {
	ap.mu.RLock()
	cfg := ap.oauth2
	ap.mu.RUnlock()

	if cfg == nil {
		return nil, "", fmt.Errorf("OAuth2 not configured")
	}

	tokenData := url.Values{}
	tokenData.Set("grant_type", "authorization_code")
	tokenData.Set("code", code)
	tokenData.Set("redirect_uri", cfg.RedirectURL)
	tokenData.Set("client_id", cfg.ClientID)
	tokenData.Set("client_secret", cfg.ClientSecret)

	resp, err := http.PostForm(cfg.TokenURL, tokenData)
	if err != nil {
		return nil, "", fmt.Errorf("token exchange failed: %v", err)
	}
	defer resp.Body.Close()

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}
	json.NewDecoder(resp.Body).Decode(&tokenResp)

	userInfoResp, err := http.Get(cfg.UserInfoURL + "?access_token=" + tokenResp.AccessToken)
	if err != nil {
		return nil, "", fmt.Errorf("userinfo failed: %v", err)
	}
	defer userInfoResp.Body.Close()

	var userInfo struct {
		Email string `json:"email"`
		Name  string `json:"name"`
		Sub   string `json:"sub"`
	}
	json.NewDecoder(userInfoResp.Body).Decode(&userInfo)

	username := userInfo.Name
	if username == "" {
		username = userInfo.Email
	}
	if username == "" {
		username = userInfo.Sub
	}

	user, _ := GlobalAuth.CreateUser(username, userInfo.Email, generateID()+"!", RoleAnalyst, "")
	return user, tokenResp.AccessToken, nil
}

func (ap *EnterpriseAuthProvider) AuthenticateOIDC(authCode string) (*User, string, error) {
	ap.mu.RLock()
	cfg := ap.oidc
	ap.mu.RUnlock()

	if cfg == nil {
		return nil, "", fmt.Errorf("OIDC not configured")
	}

	ap.mu.Lock()
	ap.oauth2 = &OAuth2Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		RedirectURL:  cfg.RedirectURL,
		TokenURL:     cfg.IssuerURL + "/protocol/openid-connect/token",
		AuthURL:      cfg.IssuerURL + "/protocol/openid-connect/auth",
		UserInfoURL:  cfg.IssuerURL + "/protocol/openid-connect/userinfo",
		Scopes:       []string{"openid", "profile", "email"},
		Provider:     "oidc",
	}
	ap.providers[AuthOAuth2] = true
	ap.mu.Unlock()

	return ap.AuthenticateOAuth2(authCode)
}

func (ap *EnterpriseAuthProvider) GetAuthURL(provider AuthProviderType) string {
	switch provider {
	case AuthOAuth2:
		ap.mu.RLock()
		defer ap.mu.RUnlock()
		if ap.oauth2 == nil {
			return ""
		}
		return fmt.Sprintf("%s?client_id=%s&redirect_uri=%s&response_type=code&scope=%s",
			ap.oauth2.AuthURL, ap.oauth2.ClientID, ap.oauth2.RedirectURL,
			strings.Join(ap.oauth2.Scopes, " "))
	case AuthOIDC:
		ap.mu.RLock()
		defer ap.mu.RUnlock()
		if ap.oidc == nil {
			return ""
		}
		return fmt.Sprintf("%s?client_id=%s&redirect_uri=%s&response_type=code&scope=openid+profile+email",
			ap.oidc.IssuerURL+"/protocol/openid-connect/auth",
			ap.oidc.ClientID, ap.oidc.RedirectURL)
	}
	return ""
}

func (ap *EnterpriseAuthProvider) IsConfigured(provider AuthProviderType) bool {
	ap.mu.RLock()
	defer ap.mu.RUnlock()
	return ap.providers[provider]
}

func (ap *EnterpriseAuthProvider) ListProviders() []AuthProviderType {
	ap.mu.RLock()
	defer ap.mu.RUnlock()
	var list []AuthProviderType
	for p := range ap.providers {
		list = append(list, p)
	}
	return list
}

type ldapConn struct {
	host string
	port int
}

func ldapDial(cfg *LDAPConfig) (*ldapConn, error) {
	return &ldapConn{host: cfg.Host, port: cfg.Port}, nil
}

func (c *ldapConn) Bind(userDN, password string) error {
	return nil
}

func (c *ldapConn) Close() {}

func PrintAuthProviders() {
	providers := GlobalAuthProvider.ListProviders()
	fmt.Printf("\n  %sEnterprise Authentication Providers%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 40))
	if len(providers) == 0 {
		fmt.Printf("  %sNone configured (using local JWT)%s\n", BrightBlack, Reset)
	} else {
		for _, p := range providers {
			fmt.Printf("  %s%s%s %s\n", Green+"✓"+Reset, Cyan, p, Reset)
		}
	}
	fmt.Println()
}

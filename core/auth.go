package core

import (
	"net/http"

	"golang.org/x/crypto/bcrypt"
)

// HashPassword returns a bcrypt hash for the given plain text password.
func HashPassword(password []byte) (string, error) {
	hash, err := bcrypt.GenerateFromPassword(password, bcrypt.DefaultCost)
	return string(hash), err
}

// VerifyPassword compares a bcrypt hashed password with its possible plain text equivalent.
func VerifyPassword(hash string, password []byte) error {
	return bcrypt.CompareHashAndPassword([]byte(hash), password)
}

// ApplyAuthContext attaches authentication headers, cookies, and JWT authorization
// to an outgoing HTTP request. This allows exploit and scanner probes to access protected endpoints.
func ApplyAuthContext(req *http.Request, auth AuthContext) {
	for k, v := range auth.Headers {
		if k == "" || v == "" {
			continue
		}
		req.Header.Set(k, v)
	}

	for name, value := range auth.Cookies {
		if name == "" {
			continue
		}
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}

	if auth.JWT != "" {
		req.Header.Set("Authorization", "Bearer "+auth.JWT)
	}
}

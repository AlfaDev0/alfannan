package scanner

import (
	"crypto/tls"
	"net/http"
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	http.DefaultTransport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	os.Exit(m.Run())
}

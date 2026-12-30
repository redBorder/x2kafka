package egress

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeCA(t *testing.T, crt *x509.Certificate) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: crt.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func otherCA(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "other"}, NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	crt, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return crt
}

func TestHTTPSenderCAFile(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	ca := writeCA(t, server.Certificate())
	// The certificate of httptest is valid for 127.0.0.1 but not for localhost
	otherName := strings.Replace(server.URL, "127.0.0.1", "localhost", 1)
	empty := filepath.Join(t.TempDir(), "empty.crt")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		cfg     HTTPConfig
		created bool
		sent    bool
	}{
		{"CA of the server", HTTPConfig{URL: server.URL, CAFile: ca}, true, true},
		{"system CAs", HTTPConfig{URL: server.URL}, true, false},
		{"another CA", HTTPConfig{URL: server.URL, CAFile: writeCA(t, otherCA(t))}, true, false},
		{"another name", HTTPConfig{URL: otherName, CAFile: ca}, true, false},
		{"missing file", HTTPConfig{URL: server.URL, CAFile: "/nonexistent"}, false, false},
		{"empty file", HTTPConfig{URL: server.URL, CAFile: empty}, false, false},
		{"insecure", HTTPConfig{URL: server.URL, Insecure: true}, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sender, err := NewHTTPSender(tt.cfg)
			if (err == nil) != tt.created {
				t.Fatalf("expected created=%v, got error %v", tt.created, err)
			}
			if err != nil {
				return
			}
			err = sender.SendBatch(context.Background(), [][]byte{[]byte(`{"a":1}`)})
			if (err == nil) != tt.sent {
				t.Errorf("expected sent=%v, got error %v", tt.sent, err)
			}
		})
	}
}

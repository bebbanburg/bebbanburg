package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestHostPolicy(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"example.com", "*.example.com"}, IPAddresses: []net.IP{net.ParseIP("203.0.113.7")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	cfg.TLS.CertFile = "cert.pem"
	files := hostPolicy(cfg, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	for host, want := range map[string]bool{
		"example.com": true, "www.example.com": true, "203.0.113.7": true,
		"a.b.example.com": false, "example.org": false, "localhost": false, "": false,
	} {
		if files(host) != want {
			t.Errorf("cert file: %q allowed=%v", host, !want)
		}
	}

	auto := &Config{}
	auto.TLS.AutocertHosts = []string{"Jane.Example", "www.jane.example."}
	allowed := hostPolicy(auto, &tls.Config{})
	if !allowed("jane.example") || !allowed("www.jane.example") || allowed("api.jane.example") {
		t.Error("autocert host list")
	}

	dev := &Config{}
	dev.TLS.SelfSigned = true
	if hostPolicy(dev, &tls.Config{}) != nil {
		t.Error("self-signed development setups are not checked")
	}
}

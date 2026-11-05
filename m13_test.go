package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTestCert(t *testing.T, certFile, keyFile, name string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
}

func TestServesHTTPSAndPicksUpARenewedCertificate(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writeTestCert(t, certFile, keyFile, "first")
	cfg, err := tlsConfig(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	served := func() string {
		t.Helper()
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].Subject.CommonName
	}
	if got := served(); got != "first" {
		t.Fatal(got)
	}
	if conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS11}); err == nil {
		conn.Close()
		t.Fatal("an old TLS version was accepted")
	}

	future := time.Now().Add(time.Minute)
	os.WriteFile(certFile, []byte("half written"), 0o600)
	os.Chtimes(certFile, future, future)
	if got := served(); got != "first" {
		t.Fatalf("a broken renewal should keep the last certificate: %s", got)
	}
	writeTestCert(t, certFile, keyFile, "second")
	future = future.Add(time.Minute)
	os.Chtimes(certFile, future, future)
	os.Chtimes(keyFile, future, future)
	if got := served(); got != "second" {
		t.Fatalf("the renewed certificate wasn't picked up: %s", got)
	}

	if _, err := tlsConfig(filepath.Join(dir, "missing"), keyFile); err == nil {
		t.Fatal("a missing certificate should stop startup")
	}
}

func TestHTTPSSettings(t *testing.T) {
	t.Setenv("PRATIQUE_LISTEN", "127.0.0.1:8443")
	t.Setenv("PRATIQUE_TLS_CERT", "cert.pem")
	if _, err := configFromEnv(); err == nil || !strings.Contains(err.Error(), "PRATIQUE_TLS_KEY") {
		t.Fatalf("a certificate with no key: %v", err)
	}
	t.Setenv("PRATIQUE_TLS_KEY", "key.pem")
	c, err := configFromEnv()
	if err != nil || c.PublicURL != "https://127.0.0.1:8443" {
		t.Fatalf("%q %v", c.PublicURL, err)
	}
	t.Setenv("PRATIQUE_PUBLIC_URL", "http://pratique.example.com")
	if _, err := configFromEnv(); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("clients would be sent to plain HTTP: %v", err)
	}
	t.Setenv("PRATIQUE_PUBLIC_URL", "https://pratique.example.com")
	if _, err := configFromEnv(); err != nil {
		t.Fatal(err)
	}

	f := writeConfig(t, "server: { tls_cert: /a/cert.pem, tls_key: /a/key.pem }\n")
	if _, _, err := parseConfigFile(f); err != nil {
		t.Fatalf("the config file should accept these: %v", err)
	}

	w := newWorld(t)
	if resp, err := http.Get(w.front.URL + "/login"); err != nil || resp.Header.Get("Strict-Transport-Security") != "" {
		t.Fatalf("no HSTS over plain HTTP: %v", err)
	}
	w.s.cfg.TLSCert = "cert.pem"
	// The server was built before this was set, so check the setting's effect through a fresh handler.
	front := w.s.routes()
	rec := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/login", nil)
	front.ServeHTTP(rec, req)
	if !strings.Contains(rec.Header().Get("Strict-Transport-Security"), "max-age=") {
		t.Fatal("HTTPS should set HSTS")
	}
}

func TestRepeatedWarningsAreGrouped(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("noisy", []npmSpec{
		{Version: "1.0.0", Time: days(90), Publisher: "a", License: "MIT", Scripts: true},
		{Version: "1.1.0", Time: days(80), Publisher: "a", License: "MIT", Scripts: true},
		{Version: "1.2.0", Time: days(70), Publisher: "a", License: "MIT", Scripts: true},
	})
	w.packument("noisy")
	_, page := w.page(w.adminBrowser(), "/packages/npm/noisy")
	if !strings.Contains(page, "On 3 versions") {
		t.Fatalf("it should be summarised once: %s", page)
	}
	if !strings.Contains(page, "<strong>Install scripts</strong></li>") {
		t.Fatal("each row should still name the warning")
	}
	if n := strings.Count(page, "<strong>Install scripts:</strong>"); n != 1 {
		t.Fatalf("the explanation should appear once, not %d times", n)
	}

	rels := []release{
		{Verdict: verdict{Signals: []riskSignal{{Code: "a", Detail: "same"}, {Code: "b", Detail: "only here"}}}},
		{Verdict: verdict{Signals: []riskSignal{{Code: "a", Detail: "same"}, {Code: "b", Detail: "differs"}}}},
	}
	got := groupRepeatedSignals(rels)
	if len(got) != 1 || got[0].Code != "a" || got[0].Versions != 2 {
		t.Fatalf("%+v", got)
	}
	if len(rels[0].Repeated) != 1 || len(rels[0].Unique) != 1 || rels[0].Unique[0].Detail != "only here" {
		t.Fatalf("different details must stay on their rows: %+v", rels[0])
	}
}

func TestVulnerabilitiesAreListedAndLinked(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("vulnmany", []npmSpec{
		{Version: "1.0.0", Time: days(50), Publisher: "a", License: "MIT"},
		{Version: "1.0.1", Time: days(40), Publisher: "a", License: "MIT"},
		{Version: "1.0.2", Time: days(30), Publisher: "a", License: "MIT"},
	})
	w.osv["vulnmany"] = `{"vulns":[
		{"id":"GHSA-wide","aliases":["CVE-2026-1111","not-a-cve"],"summary":"Wide flaw","database_specific":{"severity":"CRITICAL"},"affected":[{"package":{"name":"vulnmany","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.2"}]}]}]},
		{"id":"GHSA-narrow","summary":"Narrow flaw","database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"vulnmany","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.1"}]}]}]}
	]}`
	w.packument("vulnmany")
	_, page := w.page(w.adminBrowser(), "/packages/npm/vulnmany")
	for _, want := range []string{
		"2 advisories affect 2 versions", "On 2 versions", "On 1 version",
		`href="https://osv.dev/vulnerability/GHSA-narrow"`,
		`href="https://nvd.nist.gov/vuln/detail/CVE-2026-1111"`,
		"</strong> 2, worst critical", "</strong> 1, worst critical",
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("missing %q: %s", want, page)
		}
	}
	for _, bad := range []string{"and 1 more", "not-a-cve"} {
		if strings.Contains(page, bad) {
			t.Fatalf("should not show %q", bad)
		}
	}
}

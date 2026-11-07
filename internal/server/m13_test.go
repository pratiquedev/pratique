package server

import (
	"context"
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
	"net/url"
	"os"
	"path/filepath"
	"slices"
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

func TestGoProxyMayOnlyRedirectToItsOwnBucket(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.GoProxy = "https://proxy.golang.org"
	const goFile = "https://proxy.golang.org/github.com/a/b/@v/v1.0.0.zip"
	const bucket = "https://storage.googleapis.com/proxy-golang-org-prod/abc-github.com:a:b-v1.0.0.zip?Expires=1"
	for _, c := range []struct {
		name, from, to string
		ok             bool
	}{
		{"the Go proxy's bucket", goFile, bucket, true},
		{"someone else's bucket", goFile, "https://storage.googleapis.com/evil/x.zip", false},
		{"a bucket with a similar name", goFile, "https://storage.googleapis.com/proxy-golang-org-prod-evil/x.zip", false},
		{"climbing out of the bucket", goFile, "https://storage.googleapis.com/proxy-golang-org-prod/../evil/x.zip", false},
		{"climbing out, encoded", goFile, "https://storage.googleapis.com/proxy-golang-org-prod/%2e%2e/evil/x.zip", false},
		{"plain http", goFile, "http://storage.googleapis.com/proxy-golang-org-prod/x.zip", false},
		{"credentials in the URL", goFile, "https://u:p@storage.googleapis.com/proxy-golang-org-prod/x.zip", false},
		{"a lookalike host", goFile, "https://storage.googleapis.com.evil.example/proxy-golang-org-prod/x.zip", false},
		{"not from the Go proxy", "https://registry.npmjs.org/a/-/a-1.0.0.tgz", bucket, false},
		{"from another bucket", "https://storage.googleapis.com/evil/x", bucket, false},
	} {
		to, err := url.Parse(c.to)
		if err != nil {
			t.Fatal(err)
		}
		from, err := url.Parse(c.from)
		if err != nil {
			t.Fatal(err)
		}
		err = w.s.http.CheckRedirect(&http.Request{URL: to}, []*http.Request{{URL: from}})
		if (err == nil) != c.ok {
			t.Errorf("%s: allowed=%v, want %v (%v)", c.name, err == nil, c.ok, err)
		}
	}
}

func TestListingEventsNameEveryClientAndReadClearly(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	log := func(actor string) {
		w.s.logEventOnce(ctx, event{Actor: actor, Eco: "npm", Name: "shared", Version: "2.1.4", Action: "refused", Rule: "malware",
			Detail: "3 of 66 versions withheld from metadata. Newest: known malware (MAL-1): Bad"})
	}
	log("ci-web")
	log("ci-web") // the same client again is noise
	log("alice")  // another client is a fact the audit log must keep
	var rows int
	if err := w.s.db.QueryRow(`SELECT count(*) FROM events WHERE name='shared'`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 2 {
		t.Fatalf("one row per client: got %d", rows)
	}
	var who int
	if err := w.s.db.QueryRow(`SELECT count(DISTINCT actor) FROM events WHERE name='shared'`).Scan(&who); err != nil {
		t.Fatal(err)
	}
	if who != 2 {
		t.Fatalf("both clients should be recorded: %d", who)
	}

	_, page := w.page(w.adminBrowser(), "/activity")
	for _, want := range []string{"Known malware (MAL-1): Bad", "3 of 66 versions hidden from the list this client received, the newest being 2.1.4. The client didn&#39;t request a file."} {
		if !strings.Contains(page, want) {
			t.Fatalf("missing %q: %s", want, page)
		}
	}
	if strings.Contains(page, "withheld from metadata") {
		t.Fatal("the stored wording shouldn't reach the page")
	}

	for _, c := range []struct {
		e    event
		want string
	}{
		{event{Version: "1.0.2", Detail: "1 of 289 versions withheld from metadata. Newest: in quarantine"}, "1 of 289 versions hidden from the list this client received: 1.0.2. The client didn't request a file."},
		{event{Detail: "34 of 4298 files withheld from metadata. Newest: odd"}, "34 of 4298 files hidden from the list this client received. The client didn't request a file."},
		{event{Version: "1", Detail: "2 of 3 versions withheld from metadata. Newest: first line\nsecond line"}, "2 of 3 versions hidden from the list this client received, the newest being 1. The client didn't request a file."},
	} {
		got := eventListing(c.e)
		if got == nil || got.Note != c.want {
			t.Fatalf("%q: %+v", c.e.Detail, got)
		}
	}
	if eventListing(event{Detail: "blocked by the malware rule"}) != nil {
		t.Fatal("other events keep their own text")
	}
}

func TestThreatsOnlyClaimWhatEventsProve(t *testing.T) {
	w := newWorld(t)
	at := func(d int) int64 { return clock.Add(-time.Duration(d) * 24 * time.Hour).Unix() }
	stamp := days
	event := func(ts int64, actor, name, version, file, action, rule string) {
		t.Helper()
		if _, err := w.s.db.Exec(`INSERT INTO events (ts, actor, ip, eco, name, version, file, action, rule, detail) VALUES (?,?,'','npm',?,?,?,?,?,'')`,
			ts, actor, name, version, file, action, rule); err != nil {
			t.Fatal(err)
		}
	}
	report := func(name, id, published string) {
		w.osv[name] = `{"vulns":[{"id":"` + id + `","summary":"Steals tokens","published":"` + published + `","affected":[{"package":{"name":"` + name + `","ecosystem":"npm"},"versions":["1.0.0"]}]}]}`
	}
	specs := []npmSpec{{Version: "1.0.0", Time: days(30), Publisher: "a", License: "MIT"}, {Version: "2.0.0", Time: days(20), Publisher: "a", License: "MIT"}}
	for _, name := range []string{"caught", "listed", "escaped", "undated", "clean", "othervers", "ancient"} {
		w.addNPMSpec(name, specs)
	}

	// Requested while held, two days before the report.
	report("caught", "MAL-caught", stamp(8))
	event(at(10), "ci-web", "caught", "1.0.0", "caught-1.0.0.tgz", "held", "quarantine")
	event(at(9), "ci-web", "caught", "1.0.0", "caught-1.0.0.tgz", "held", "quarantine")
	event(at(9), "alice", "caught", "1.0.0", "caught-1.0.0.tgz", "held", "quarantine")
	// Only hidden from a listing, and already reported: no margin, and nobody requested it.
	report("listed", "MAL-listed", stamp(400))
	event(at(5), "ci-api", "listed", "1.0.0", "", "refused", "malware")
	// Held at first, then downloaded anyway, so it was not stopped.
	report("escaped", "MAL-escaped", stamp(3))
	event(at(6), "ci-web", "escaped", "1.0.0", "escaped-1.0.0.tgz", "held", "quarantine")
	event(at(4), "ci-web", "escaped", "1.0.0", "escaped-1.0.0.tgz", "cleared", "age")
	// A report with no date can't support a margin.
	report("undated", "MAL-undated", "")
	event(at(3), "bob", "undated", "1.0.0", "undated-1.0.0.tgz", "refused", "malware")
	// Blocked with no report, a report on a different version, and blocked outside the window.
	event(at(3), "ci-web", "clean", "1.0.0", "clean-1.0.0.tgz", "held", "quarantine")
	report("othervers", "MAL-other", stamp(1))
	event(at(3), "ci-web", "othervers", "2.0.0", "othervers-2.0.0.tgz", "held", "quarantine")
	report("ancient", "MAL-ancient", stamp(200))
	event(at(300), "ci-web", "ancient", "1.0.0", "ancient-1.0.0.tgz", "held", "quarantine")
	w.s.openIncident(context.Background(), "malware-after-pull", "npm", "escaped", "1.0.0", "MAL-escaped: cached")

	rep, err := w.s.threats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, row := range rep.Rows {
		got = append(got, row.Name)
	}
	if want := []string{"undated", "listed", "caught"}; !slices.Equal(got, want) {
		t.Fatalf("stopped releases, newest first: got %v, want %v", got, want)
	}
	if rep.Before != 1 || rep.Requested != 2 || rep.Reached != 1 || rep.Checked != 6 || rep.Unchecked != 0 {
		t.Fatalf("%+v", rep)
	}
	byName := map[string]threatRow{}
	for _, row := range rep.Rows {
		byName[row.Name] = row
	}
	if r := byName["caught"]; r.Margin != "2 days" || !r.Requested || r.How != "Quarantine" || !r.ReportLink {
		t.Fatalf("caught: %+v", r)
	}
	if r := byName["listed"]; r.Margin != "" || r.Requested || r.How != "Known malware" {
		t.Fatalf("listed: %+v", r)
	}
	if r := byName["undated"]; r.Margin != "" || !r.Reported.IsZero() {
		t.Fatalf("undated: %+v", r)
	}
	if len(rep.Actors) == 0 || rep.Actors[0].Label != "ci-web" || rep.Actors[0].N != 2 {
		t.Fatalf("actors: %+v", rep.Actors)
	}
	// caught was released 30 days ago and reported 8 days ago, so 22 days old at the report. listed was
	// reported before its release date here, so it can't say anything about quarantine.
	if rep.DatedRelease != 1 || rep.Quarantines[3].N != 0 || rep.Quarantines[4].N != 1 {
		t.Fatalf("quarantines: %d %+v", rep.DatedRelease, rep.Quarantines)
	}

	_, page := w.page(w.adminBrowser(), "/threats")
	for _, want := range []string{"Threats stopped", `href="https://osv.dev/vulnerability/MAL-caught"`, "2 days early", "Hidden from a listing", "Already reported", "1 of 1"} {
		if !strings.Contains(page, want) {
			t.Fatalf("missing %q: %s", want, page)
		}
	}
	for _, bad := range []string{"MAL-escaped", "MAL-ancient", "MAL-other"} {
		if strings.Contains(page, bad) {
			t.Fatalf("should not list %q", bad)
		}
	}
	// With no date, the page can't say the report came first.
	if !strings.Contains(page, `data-label="Margin"><span class="muted">Unknown</span>`) {
		t.Fatalf("an undated report's margin should be unknown: %s", page)
	}
}

func TestThreatsEmptyStateDoesNotClaimSafety(t *testing.T) {
	w := newWorld(t)
	_, page := w.page(w.adminBrowser(), "/threats")
	if !strings.Contains(page, "hasn't blocked anything") {
		t.Fatalf("nothing blocked: %s", page)
	}
	w.addNPMSpec("clean", []npmSpec{{Version: "1.0.0", Time: days(30), Publisher: "a", License: "MIT"}})
	if _, err := w.s.db.Exec(`INSERT INTO events (ts, actor, ip, eco, name, version, file, action, rule, detail) VALUES (?,'a','','npm','clean','1.0.0','f.tgz','held','quarantine','')`, clock.Add(-24*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	_, page = w.page(w.adminBrowser(), "/threats")
	if !strings.Contains(page, "None of the 1 release") || !strings.Contains(page, "proof they were safe") {
		t.Fatalf("blocked but unreported: %s", page)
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

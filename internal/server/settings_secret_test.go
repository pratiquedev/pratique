package server

import (
	"net"
	"net/url"
	"sync"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// bindRecorder accepts every bind and records "dn / password".
type bindRecorder struct {
	mu  sync.Mutex
	got []string
	l   net.Listener
}

func newBindRecorder(t *testing.T) *bindRecorder {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &bindRecorder{l: l}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				for {
					p, err := ber.ReadPacket(conn)
					if err != nil || len(p.Children) < 2 {
						return
					}
					op := p.Children[1]
					if op.Tag != ber.Tag(ldap.ApplicationBindRequest) || len(op.Children) < 3 {
						return
					}
					dn, _ := op.Children[1].Value.(string)
					d.mu.Lock()
					d.got = append(d.got, dn+" / "+op.Children[2].Data.String())
					d.mu.Unlock()
					id, _ := p.Children[0].Value.(int64)
					conn.Write(ldapResult(id, ber.Tag(ldap.ApplicationBindResponse), int64(ldap.LDAPResultSuccess)).Bytes())
				}
			}()
		}
	}()
	return d
}

func (d *bindRecorder) url() string { return "ldap://" + d.l.Addr().String() }

func (d *bindRecorder) binds() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.got...)
}

func ldapSettingsForm(target, emailAttr string) url.Values {
	return url.Values{"section": {"ldap"}, "ldap_url": {target}, "ldap_bind_dn": {"cn=svc,dc=x"}, "ldap_user_base": {"dc=x"},
		"ldap_user_filter": {"(|(mail={login})(uid={login}))"}, "ldap_email_attr": {emailAttr}}
}

// A new directory URL must not get the kept bind password: the save needs the password again.
func TestDirectoryURLChangeNeedsTheBindPasswordAgain(t *testing.T) {
	cleanConfigEnv(t)
	w := newWorld(t)
	if w.s.secretsKey == nil { // Postgres in CI: no key file, so give it the variable's worth
		w.s.secretsKey = make([]byte, 32)
	}
	first, second := newBindRecorder(t), newBindRecorder(t)
	admin := w.adminBrowser()
	form := ldapSettingsForm(first.url(), "mail")
	form.Set("ldap_bind_password", "dummy-bind-secret")
	if code, body, _ := w.form(admin, "/settings/config", form); code != 303 {
		t.Fatalf("save of URL and password: %d %.300s", code, body)
	}
	if code, _, _ := w.form(admin, "/settings/config", ldapSettingsForm(second.url(), "mail")); code != 400 || len(second.binds()) != 0 {
		t.Errorf("URL change without the password: %d, %d binds at the new address; want 400 and none", code, len(second.binds()))
	}
	form = ldapSettingsForm(second.url(), "mail")
	form.Set("ldap_bind_password", "dummy-bind-secret-2")
	if code, body, _ := w.form(admin, "/settings/config", form); code != 303 || len(second.binds()) == 0 {
		t.Errorf("URL change with a new password: %d %.300s", code, body)
	}
}

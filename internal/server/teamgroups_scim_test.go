package server

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"
)

// SCIM alone decides who is in a group that SCIM manages: a group remembered from sign-in doesn't outlive a removal there.
func TestRememberedGroupEndsWhenSCIMRemovesThePerson(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	w.s.cfg.AllowAnonymous = false
	w.s.cfg.Allowed = []string{"@example.com"}
	w.s.cfg.SCIMToken = testSCIMToken
	w.mapTeam("payments", "payments-devs")
	alice, bob := w.scimUser("alice@example.com"), w.scimUser("bob@example.com")
	code, g := w.scim(http.MethodPost, "/Groups", fmt.Sprintf(`{"displayName":"payments-devs","members":[{"value":%q},{"value":%q}]}`, alice, bob))
	if code != 201 {
		t.Fatalf("group: %d %v", code, g)
	}
	gid := g["id"].(string)
	// The same row that a sign-in with a groups claim writes (auth.go:541, identity.go:83). Only alice has it.
	if err := w.s.rememberGroups(ctx, "alice@example.com", []string{"payments-devs"}); err != nil {
		t.Fatal(err)
	}
	aliceTok := w.teamToken("alice@example.com", "laptop", "", false)
	bobTok := w.teamToken("bob@example.com", "laptop", "", false)
	pkg := projectPackage{"npm", "left-pad", "1.0.0"}
	// Control: a current member writes the team's project.
	if code, _ := w.report(bobTok, "pay-svc", pkg); code != 200 || w.ownerOf("pay-svc") != "team:payments" || w.packagesOf("pay-svc") != 1 {
		t.Fatalf("setup: %d owner=%q packages=%d", code, w.ownerOf("pay-svc"), w.packagesOf("pay-svc"))
	}
	for _, id := range []string{alice, bob} {
		if code, body := w.scim(http.MethodPatch, "/Groups/"+gid, fmt.Sprintf(`{"Operations":[{"op":"remove","path":"members[value eq \"%s\"]"}]}`, id)); code/100 != 2 {
			t.Fatalf("SCIM remove: %d %v", code, body)
		}
	}
	var members int
	if err := w.s.db.QueryRow(`SELECT count(*) FROM people_group_members WHERE group_id=?`, gid).Scan(&members); err != nil || members != 0 {
		t.Fatalf("SCIM members after removal: %d %v", members, err)
	}
	// Control: the member that only SCIM listed loses the team on the next request.
	if code, _ := w.report(bobTok, "pay-svc", pkg); code != 403 {
		t.Fatalf("control: bob should get 403, got %d", code)
	}
	w.advance(30 * 24 * time.Hour)
	if code, _ := w.report(aliceTok, "pay-svc", pkg); code != 403 || w.packagesOf("pay-svc") != 1 {
		t.Errorf("alice after the SCIM removal: %d, %d packages; want 403 and the report unchanged", code, w.packagesOf("pay-svc"))
	}
}

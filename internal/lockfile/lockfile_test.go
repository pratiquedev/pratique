package lockfile

import (
	"strings"
	"testing"
)

func TestLockcheckComposer(t *testing.T) {
	lock := `{
  "packages": [
    {"name": "a/clean", "homepage": "https://github.com/a/clean",
     "dist": {"type": "zip", "url": "https://pratique.example.com/composer/dists/a/clean/1.0.0.zip"},
     "support": {"issues": "https://github.com/a/clean/issues"},
     "funding": [{"url": "https://github.com/sponsors/a", "type": "github"}]},
    {"name": "b/bypass",
     "source": {"type": "git", "url": "https://github.com/b/bypass.git"},
     "dist": {"type": "zip", "url": "https://pratique.example.com/composer/dists/b/bypass/1.0.0.zip"}}
  ],
  "packages-dev": [
    {"name": "c/dev", "dist": {"type": "zip", "url": "https://api.github.com/repos/c/dev/zipball/abc"}}
  ]
}`
	got, err := Scan(strings.NewReader(lock), "composer.lock", "pratique.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !strings.Contains(got[0].Source, "b/bypass.git") || !strings.Contains(got[1].Source, "api.github.com") {
		t.Fatalf("findings: %+v", got)
	}
	if got[0].Line != 8 {
		t.Errorf("line = %d", got[0].Line)
	}
	if _, err := Scan(strings.NewReader("not json"), "composer.lock", "x"); err == nil {
		t.Fatal("an unreadable lockfile must fail, not pass")
	}
}

func TestLockcheckReadsYarnBerry(t *testing.T) {
	lock := `__metadata:
  version: 8

"evil@https://evil.example/x.tgz":
  version: 1.0.0
  resolution: "evil@https://evil.example/x.tgz#hash=abc"

"@scope/git@git@github.com:x/y.git":
  resolution: "@scope/git@git@github.com:x/y.git#commit=abc"

"fine@npm:^1.0.0":
  resolution: "fine@npm:1.0.0"
`
	got, err := Scan(strings.NewReader(lock), "yarn.lock", "pratique.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
}

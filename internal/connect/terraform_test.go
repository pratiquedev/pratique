package connect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTerraformConfig(t *testing.T) {
	mine := "plugin_cache_dir = \"$HOME/.terraform.d/plugin-cache\"\n"
	got, err := setTerraformConfig(mine, "https://pratique.example", "prq_abc")
	if err != nil || !strings.HasPrefix(got, mine) || !strings.Contains(got, `"modules.v1"   = "https://pratique.example/terraform/v1/modules/"`) || !strings.Contains(got, `"providers.v1" = "https://pratique.example/opentofu/v1/providers/"`) || strings.Count(got, `token = "prq_abc"`) != 2 {
		t.Fatalf("%v\n%s", err, got)
	}
	// A second login replaces the block, and logout gives the file back as it was.
	again, err := setTerraformConfig(got, "https://pratique.example", "prq_new")
	if err != nil || strings.Contains(again, "prq_abc") || strings.Count(again, "host ") != 2 {
		t.Fatalf("%v\n%s", err, again)
	}
	if back := removeBlock(again); back != mine {
		t.Fatalf("logout left %q", back)
	}
	// Someone's own settings for the registry aren't overwritten.
	for _, host := range []string{"registry.terraform.io", "registry.opentofu.org"} {
		if _, err := setTerraformConfig(`credentials "`+host+`" { token = "x" }`+"\n", "https://pratique.example", "prq_abc"); err == nil {
			t.Fatalf("existing credentials for %s should stop login", host)
		}
	}
}

// OpenTofu reads its own file when there is one, and Terraform's otherwise.
func TestTofuConfigPath(t *testing.T) {
	home := t.TempDir()
	e := &Env{Home: home, Getenv: func(string) string { return "" }, Run: func(name string, _ ...string) (string, error) { return "", nil }}
	if got := e.terraformConfigPaths(); len(got) != 1 || got[0] != filepath.Join(home, ".terraformrc") {
		t.Fatalf("with no .tofurc, both tools read one file: %v", got)
	}
	if err := os.WriteFile(filepath.Join(home, ".tofurc"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := e.terraformConfigPaths(); len(got) != 2 || got[1] != filepath.Join(home, ".tofurc") {
		t.Fatalf("with a .tofurc, each tool has its own file: %v", got)
	}
}

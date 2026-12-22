package connect

import (
	"strings"
	"testing"
)

func TestTerraformConfig(t *testing.T) {
	mine := "plugin_cache_dir = \"$HOME/.terraform.d/plugin-cache\"\n"
	got, err := setTerraformConfig(mine, "https://pratique.example", "prq_abc")
	if err != nil || !strings.HasPrefix(got, mine) || !strings.Contains(got, `"modules.v1"   = "https://pratique.example/terraform/v1/modules/"`) || !strings.Contains(got, `token = "prq_abc"`) {
		t.Fatalf("%v\n%s", err, got)
	}
	// A second login replaces the block, and logout gives the file back as it was.
	again, err := setTerraformConfig(got, "https://pratique.example", "prq_new")
	if err != nil || strings.Contains(again, "prq_abc") || strings.Count(again, "host ") != 1 {
		t.Fatalf("%v\n%s", err, again)
	}
	if back := removeBlock(again); back != mine {
		t.Fatalf("logout left %q", back)
	}
	// Someone's own settings for the registry aren't overwritten.
	if _, err := setTerraformConfig(`credentials "registry.terraform.io" { token = "x" }`+"\n", "https://pratique.example", "prq_abc"); err == nil {
		t.Fatal("existing credentials for the registry should stop login")
	}
}

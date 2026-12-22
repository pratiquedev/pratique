package connect

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Terraform and OpenTofu each read one CLI configuration file. Login adds a marked block that sends
// the two services of each tool's registry to Pratique, with the token as that host's credentials, so
// the sources in .tf files and the provider addresses in lock files stay as they are. The block names
// both registries in every file: a tool ignores the host it doesn't use.

var terraformRegistries = []struct{ host, path string }{{"registry.terraform.io", "terraform"}, {"registry.opentofu.org", "opentofu"}}

func (e *Env) terraformConfigPath() string {
	if p := e.Getenv("TF_CLI_CONFIG_FILE"); p != "" {
		return p
	}
	if e.Windows {
		return filepath.Join(e.Getenv("APPDATA"), "terraform.rc")
	}
	return filepath.Join(e.Home, ".terraformrc")
}

// tofuConfigPath is the file OpenTofu reads: its own when there is one, and Terraform's otherwise.
// Making a .tofurc would stop OpenTofu from reading the settings someone keeps in .terraformrc.
func (e *Env) tofuConfigPath() string {
	if p := e.Getenv("TF_CLI_CONFIG_FILE"); p != "" {
		return p
	}
	own := filepath.Join(e.Home, ".tofurc")
	if e.Windows {
		own = filepath.Join(e.Getenv("APPDATA"), "tofu.rc")
	}
	if _, err := os.Stat(own); err == nil {
		return own
	}
	return e.terraformConfigPath()
}

// terraformConfigPaths lists the files to set up, for the tools that are installed.
func (e *Env) terraformConfigPaths() []string {
	var paths []string
	if _, err := e.Run("terraform", "version"); err == nil {
		paths = append(paths, e.terraformConfigPath())
	}
	if _, err := e.Run("tofu", "version"); err == nil && !slices.Contains(paths, e.tofuConfigPath()) {
		paths = append(paths, e.tofuConfigPath())
	}
	return paths
}

func setTerraformConfig(content, base, token string) (string, error) {
	var block strings.Builder
	for _, r := range terraformRegistries {
		if strings.Contains(removeBlock(content), `"`+r.host+`"`) {
			return "", errors.New("already has settings for " + r.host + "; remove them and run this again")
		}
		block.WriteString(`host "` + r.host + `" {
  services = {
    "providers.v1" = "` + base + `/` + r.path + `/v1/providers/"
    "modules.v1"   = "` + base + `/` + r.path + `/v1/modules/"
  }
}
credentials "` + r.host + `" {
  token = "` + token + `"
}
`)
	}
	return setBlock(content, block.String()), nil
}

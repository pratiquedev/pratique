package connect

import (
	"errors"
	"path/filepath"
	"strings"
)

// Terraform reads one CLI configuration file. Login adds a marked block that sends the two services
// of registry.terraform.io to Pratique, with the token as that host's credentials, so the sources in
// .tf files and the provider addresses in lock files stay as they are.
// OpenTofu isn't set up: its default registry is registry.opentofu.org, which the server doesn't mirror.

const terraformRegistry = "registry.terraform.io"

func (e *Env) terraformConfigPath() string {
	if p := e.Getenv("TF_CLI_CONFIG_FILE"); p != "" {
		return p
	}
	if e.Windows {
		return filepath.Join(e.Getenv("APPDATA"), "terraform.rc")
	}
	return filepath.Join(e.Home, ".terraformrc")
}

func (e *Env) hasTerraform() bool {
	_, err := e.Run("terraform", "version")
	return err == nil
}

func setTerraformConfig(content, base, token string) (string, error) {
	if strings.Contains(removeBlock(content), `"`+terraformRegistry+`"`) {
		return "", errors.New("already has settings for " + terraformRegistry + "; remove them and run this again")
	}
	return setBlock(content, `host "`+terraformRegistry+`" {
  services = {
    "providers.v1" = "`+base+`/terraform/v1/providers/"
    "modules.v1"   = "`+base+`/terraform/v1/modules/"
  }
}
credentials "`+terraformRegistry+`" {
  token = "`+token+`"
}
`), nil
}

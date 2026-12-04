package connect

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// dotnet and nuget read a user-level NuGet.Config. Login adds Pratique as the only package source,
// after a <clear/> that drops the sources listed before it, nuget.org among them. Each addition is a
// marked block, and logout cuts out exactly those bytes.

func (e *Env) nugetConfigPath() string {
	if e.Windows {
		return filepath.Join(e.Getenv("APPDATA"), "NuGet", "NuGet.Config")
	}
	return filepath.Join(e.Home, ".nuget", "NuGet", "NuGet.Config")
}

// hasNuGet also counts the folder NuGet keeps, because a project can bring its own SDK.
func (e *Env) hasNuGet() bool {
	if _, err := os.Stat(filepath.Dir(e.nugetConfigPath())); err == nil {
		return true
	}
	_, err := e.Run("dotnet", "--version")
	return err == nil
}

// setNuGetConfig puts Pratique last in <packageSources>, after a <clear/>, so nothing listed earlier
// in this file or in a machine-wide one is used. The token is in <packageSourceCredentials>.
func setNuGetConfig(content, url, token string, insecure bool) (string, error) {
	rest := removeNuGetConfig(content)
	lower := strings.ToLower(rest)
	switch {
	case strings.Contains(lower, "<packagesourcemapping"):
		return "", errors.New("maps packages to sources, which would name sources Pratique replaces; remove <packageSourceMapping> and run this again")
	case strings.Contains(lower, `key="pratique"`) || strings.Contains(lower, "<pratique>"):
		return "", errors.New("already has a source called pratique; remove it and run this again")
	}
	extra := ""
	if insecure {
		extra = ` allowInsecureConnections="true"`
	}
	source := "    <clear />\n    <add key=\"pratique\" value=\"" + xmlText(url) + "\" protocolVersion=\"3\"" + extra + " />\n"
	creds := "    <pratique>\n      <add key=\"Username\" value=\"token\" />\n      <add key=\"ClearTextPassword\" value=\"" + xmlText(token) + "\" />\n    </pratique>\n"
	if strings.TrimSpace(rest) == "" {
		return markXML("<configuration>\n  <packageSources>\n" + source + "  </packageSources>\n  <packageSourceCredentials>\n" + creds + "  </packageSourceCredentials>\n</configuration>\n"), nil
	}
	var err error
	if rest, err = appendXML(rest, "packageSources", source); err != nil {
		return "", err
	}
	return appendXML(rest, "packageSourceCredentials", creds)
}

// appendXML puts item last inside the element tag, adding the element if there isn't one. It only
// adds a marked block, so removeNuGetConfig gives back the same bytes.
func appendXML(content, tag, item string) (string, error) {
	if strings.Contains(content, "<"+tag+"/>") || strings.Contains(content, "<"+tag+" />") {
		return "", fmt.Errorf("has an empty <%s/> element; remove it and run this again", tag)
	}
	i := strings.LastIndex(content, "</"+tag+">")
	if i < 0 {
		if i = strings.LastIndex(content, "</configuration>"); i < 0 {
			return "", errors.New("isn't a NuGet.Config file")
		}
		item = "  <" + tag + ">\n" + item + "  </" + tag + ">\n"
	}
	// At the start of the closing tag's line when it has one to itself, to keep the indentation.
	if start := strings.LastIndexByte(content[:i], '\n') + 1; strings.TrimSpace(content[start:i]) == "" {
		i = start
	}
	return content[:i] + markXML(item) + content[i:], nil
}

func removeNuGetConfig(content string) string {
	for {
		i := strings.Index(content, xmlBlockStart)
		if i < 0 {
			return content
		}
		j := strings.Index(content[i:], xmlBlockEnd+"\n")
		if j < 0 {
			return content
		}
		content = content[:i] + content[i+j+len(xmlBlockEnd)+1:]
	}
}

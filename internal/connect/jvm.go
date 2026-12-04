package connect

import (
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Maven reads ~/.m2/settings.xml, and Gradle runs every script in its init.d folder before a build.

const (
	xmlBlockStart = "<!-- pratique-connect: begin -->"
	xmlBlockEnd   = "<!-- pratique-connect: end -->"
)

func (e *Env) mavenSettingsPath() string { return filepath.Join(e.Home, ".m2", "settings.xml") }

func (e *Env) gradleHome() string {
	if h := e.Getenv("GRADLE_USER_HOME"); h != "" {
		return h
	}
	return filepath.Join(e.Home, ".gradle")
}

func (e *Env) gradleInitPath() string {
	return filepath.Join(e.gradleHome(), "init.d", "pratique.gradle")
}

func (e *Env) gradlePropertiesPath() string {
	return filepath.Join(e.gradleHome(), "gradle.properties")
}

// hasMaven and hasGradle also count a home folder, because projects often run their own wrapper.
func (e *Env) hasMaven() bool {
	if _, err := os.Stat(filepath.Join(e.Home, ".m2")); err == nil {
		return true
	}
	_, err := e.Run("mvn", "--version")
	return err == nil
}

func (e *Env) hasGradle() bool {
	if _, err := os.Stat(e.gradleHome()); err == nil {
		return true
	}
	_, err := e.Run("gradle", "--version")
	return err == nil
}

func xmlText(s string) string {
	var b strings.Builder
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

func markXML(s string) string { return xmlBlockStart + "\n" + s + xmlBlockEnd + "\n" }

// setMavenSettings adds a mirror for every repository and the token for it, each in a marked block
// that removeMavenSettings takes out again. Everything else in the file stays as it is.
func setMavenSettings(content, url, token string) (string, error) {
	rest := removeMavenSettings(content)
	mirror := "    <mirror>\n      <id>pratique</id>\n      <mirrorOf>*</mirrorOf>\n      <url>" + xmlText(url) + "</url>\n    </mirror>\n"
	server := "    <server>\n      <id>pratique</id>\n      <username>token</username>\n      <password>" + xmlText(token) + "</password>\n    </server>\n"
	if strings.TrimSpace(rest) == "" {
		return markXML("<settings>\n  <mirrors>\n" + mirror + "  </mirrors>\n  <servers>\n" + server + "  </servers>\n</settings>\n"), nil
	}
	// Maven prefers a mirror that names a repository over one for *, so another mirror would win.
	if strings.Contains(rest, "<mirrorOf>") {
		return "", errors.New("already sets a mirror; remove it and run this again")
	}
	var err error
	if rest, err = insertXML(rest, "mirrors", mirror); err != nil {
		return "", err
	}
	return insertXML(rest, "servers", server)
}

// insertXML puts item first inside the element tag, adding the element if there isn't one.
func insertXML(content, tag, item string) (string, error) {
	if strings.Contains(content, "<"+tag+"/>") {
		return "", fmt.Errorf("has an empty <%s/> element; remove it and run this again", tag)
	}
	if i := strings.Index(content, "<"+tag+">"); i >= 0 {
		at := i + len(tag) + 2
		if nl := strings.IndexByte(content[at:], '\n'); nl >= 0 && strings.TrimSpace(content[at:at+nl]) == "" {
			at += nl + 1
			return content[:at] + markXML(item) + content[at:], nil
		}
		return content[:at] + "\n" + markXML(item) + content[at:], nil
	}
	i := strings.LastIndex(content, "</settings>")
	if i < 0 {
		return "", errors.New("isn't a Maven settings file")
	}
	block := markXML("  <" + tag + ">\n" + item + "  </" + tag + ">\n")
	if start := strings.LastIndexByte(content[:i], '\n') + 1; strings.TrimSpace(content[start:i]) == "" {
		return content[:start] + block + content[start:], nil
	}
	return content[:i] + "\n" + block + content[i:], nil
}

func removeMavenSettings(content string) string {
	return removeMarked(content, xmlBlockStart, xmlBlockEnd)
}

// gradleInit makes every build take plugins and dependencies from Pratique, whatever repositories it
// declares. It reads the token from gradle.properties, so the script itself holds no secret.
func gradleInit(base string, insecure bool) string {
	return fmt.Sprintf(`// Written by pratique-connect, and removed by pratique-connect logout. Every Gradle build on this
// machine gets its plugins and dependencies from Pratique, with the token from gradle.properties.
import org.gradle.api.initialization.resolve.RepositoriesMode

def pratiqueProps = new Properties()
def pratiquePropsFile = new File(gradle.gradleUserHomeDir, 'gradle.properties')
if (pratiquePropsFile.exists()) {
    pratiquePropsFile.withInputStream { pratiqueProps.load(it) }
}
def usePratique = { RepositoryHandler repos ->
    repos.maven {
        name = 'pratique'
        url = '%s/maven/'
        allowInsecureProtocol = %t
        credentials {
            username = pratiqueProps.getProperty('pratiqueUsername', 'token')
            password = pratiqueProps.getProperty('pratiquePassword', '')
        }
        authentication { basic(BasicAuthentication) }
    }
    repos.all { ArtifactRepository r ->
        if (r.name != 'pratique') {
            repos.remove(r)
        }
    }
}
def projectRepos = true
beforeSettings { settings ->
    usePratique(settings.pluginManagement.repositories)
    usePratique(settings.dependencyResolutionManagement.repositories)
}
settingsEvaluated { settings ->
    projectRepos = settings.dependencyResolutionManagement.repositoriesMode.get() != RepositoriesMode.FAIL_ON_PROJECT_REPOS
}
allprojects { project ->
    usePratique(project.buildscript.repositories)
    if (projectRepos) {
        usePratique(project.repositories)
    }
}
`, base, insecure)
}

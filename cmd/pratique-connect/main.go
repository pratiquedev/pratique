// Command pratique-connect signs a developer in to Pratique and sets up their package managers to use it.
// It has no dependencies outside the standard library, so it stays small enough to download from the server.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/pratiquedev/pratique/internal/connect"
)

const usage = `Usage:
  pratique-connect login [server]   sign in through the browser and set up npm, pip, uv, Go, Composer, Maven, Gradle, NuGet, Terraform and OpenTofu;
                                    without a server, renews the token for the one this machine uses
      --token-stdin                 read a token from standard input instead of signing in
  pratique-connect doctor           check that every installed tool really uses Pratique
  pratique-connect logout           revoke the token and undo the changes
  pratique-connect status           show the server, the signed-in person and what was set up
  pratique-connect update           replace this tool with the server's current build
  pratique-connect version          print this tool's version
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "pratique-connect:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Print(usage)
		return nil
	}
	e, err := connect.System()
	if err != nil {
		return err
	}
	switch args[0] {
	case "login":
		var server string
		stdin := false
		for _, a := range args[1:] {
			if a == "--token-stdin" {
				stdin = true
			} else {
				server = a
			}
		}
		if server == "" {
			server = e.SavedServer()
		}
		if server == "" {
			return errors.New("which server? run pratique-connect login https://pratique.example.com")
		}
		u, err := connect.ServerURL(server)
		if err != nil {
			return err
		}
		if err := e.Preflight(u); err != nil {
			return err
		}
		var token string
		if stdin {
			line, err := bufio.NewReader(os.Stdin).ReadString('\n')
			if err != nil && line == "" {
				return errors.New("no token on standard input")
			}
			token = strings.TrimSpace(line)
		} else {
			host, _ := os.Hostname()
			if token, err = e.SignIn(u, host); err != nil {
				return err
			}
		}
		id, err := e.Whoami(u, token)
		if err != nil {
			return err
		}
		fmt.Printf("Signed in as %s. Setting up:\n", id.Actor)
		if err := e.Configure(u, token); err != nil {
			if !stdin {
				e.Revoke(u, token) // a token stored nowhere would stay valid for 90 days
			}
			return fmt.Errorf("%w\nRun pratique-connect logout to undo what was changed", err)
		}
		fmt.Println("Done. Run pratique-connect doctor to check every tool.")
	case "doctor":
		if !e.Doctor() {
			os.Exit(1)
		}
	case "status":
		return e.Status()
	case "update":
		saved := e.SavedServer()
		if len(args) > 1 {
			saved = args[1]
		}
		u, err := connect.ServerURL(saved)
		if err != nil {
			return errors.New("which server? run pratique-connect update https://pratique.example.com")
		}
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if exe, err = filepath.EvalSymlinks(exe); err != nil {
			return err
		}
		if err := e.Update(u, runtime.GOOS, runtime.GOARCH, exe); err != nil {
			return err
		}
		fmt.Println("Updated", exe)
	case "version", "--version":
		fmt.Println("pratique-connect", connect.Version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	case "logout":
		if err := e.Disconnect(); err != nil {
			return err
		}
		fmt.Println("Token revoked and settings restored.")
	default:
		fmt.Print(usage)
		return fmt.Errorf("unknown command %q", args[0])
	}
	return nil
}

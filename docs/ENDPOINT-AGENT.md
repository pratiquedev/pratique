# Developer machines: setup tool and capture agent

Pratique protects only the installs that go through it. On CI and inside an office network, the network edge can
block or redirect the public registries (see [Block direct access](OPERATIONS.md#block-direct-access)). Laptops are
harder: they leave the office, and many companies have no web gateway at all. This document describes three
levels of support on the developer's machine. Level 1 is built. Levels 2 and 3 are designs.

Whatever runs on a laptop can be removed by someone with admin rights on it. Real enforcement stays at the network
edge and in device management (MDM), which keeps the tool installed. The tool on the laptop removes friction and
covers machines off the network.

## Level 1: `pratique-connect` (built)

A small command-line tool that signs the developer in and sets up every installed package manager.

```sh
curl -fsSL https://pratique.example.com/connect/install.sh | sh
```

The script downloads the build for the machine from the Pratique server and runs
`pratique-connect login https://pratique.example.com`.

### Where it comes from

The Docker image contains builds for Linux, macOS and Windows on amd64 and arm64, and the server hands them out at
`/connect/download/pratique-connect-<os>-<arch>[.exe]`. A customer needs no other download site, and the tool
always matches the server version. It uses only Go's standard library, so each build is about 6 MB.
Public releases (GitHub Releases, Homebrew, winget, signed and notarized macOS builds) come later, once the
repository is public.

### Sign-in

The tool uses the device flow (RFC 8628), the same as `gh auth login`:

1. The tool asks the server for a code and prints it with the address `/connect/device`.
2. The person opens that page in any browser, signs in the usual way (single sign-on, LDAP or the admin
   token), types the code, sees which machine asked and from what address, and approves.
3. The tool, polling every 5 seconds, collects a new personal token.

The device flow works over SSH and on a remote VPS, where a browser can't reach a callback on the machine. The
token never appears in a URL. The server stores only a hash of the polling code; codes last 10 minutes and work
once. Checking a code mints nothing; only the Approve button does. The token is a plain personal token: it can't
publish, isn't a bot, expires after 90 days, and shows on the person's Tokens page as `connect: <hostname>`.
Instances that only allow the admin token can pipe a token in instead: `pratique-connect login <server> --token-stdin`.

### What it changes

Only user-level settings, never a project's files. Each change keeps the rest of the file, writes atomically and
gives the same result when run twice. `pratique-connect logout` revokes the token and puts back what was there.

| Tool | Setting | Token |
|---|---|---|
| npm, pnpm, Yarn 1, Bun | `registry` in `~/.npmrc` (or `$NPM_CONFIG_USERCONFIG`) | `//host/npm/:_authToken` in the same file |
| pip | `global.index-url`, set with `pip config --user` | `~/.netrc` |
| uv | A marked `[[index]]` block in `~/.config/uv/uv.toml` | `~/.netrc` |
| Go | `GOPROXY`, set with `go env -w` | `~/.netrc` (Go sends it over HTTPS only) |
| Composer | The global `repositories.pratique` and `repo.packagist false`, set with `composer config --global` | `auth.json` in Composer's home |
| Yarn 2+ | `npmRegistryServer` in `~/.yarnrc.yml` | `npmAuthToken` in the same file |

Tools that aren't installed are skipped; run `login` again after installing one. `.netrc` gets one line per
host, with and without the port, because Go matches the port and pip doesn't. An entry for the same host that
spans several lines is refused rather than rewritten.

Tokens sit in files only the user can read (mode 600), because npm, Go and Composer read plain files. The OS
keychain doesn't help until level 2, where the agent holds the token itself.

Plain HTTP is refused except on the machine itself, so a token never crosses a network unencrypted.

### Checking

`pratique-connect doctor` asks each installed tool for its effective setting (`npm config get registry`,
`pip config get`, `go env GOPROXY`, `composer config`), so an environment variable or project file that overrides
the user setting shows up. It also checks that the server accepts the token. It exits non-zero when something
needs fixing, so device management can run it on a schedule.

Yarn 2 and later don't read `.npmrc`, so the tool writes a marked block in `~/.yarnrc.yml`
(`npmRegistryServer`, `npmAuthToken`, and `unsafeHttpWhitelist` for a local `http://` server). It refuses if the
file already sets those keys outside its block. A project's own `.yarnrc.yml` overrides it, which `doctor` reports.

**Poetry** has no global package source, so it is not set up. Doctor prints the `poetry source add` command for
each project.

`logout` deletes the files that login created once nothing else is left in them, and leaves Packagist off if it
was off before login.

## Level 2: capture agent (design)

A small service on the laptop that receives traffic for the public registry hostnames and sends it to Pratique.
It catches every client, whatever its settings or flags, because it works on the hostname rather than the
client's configuration.

- **Hostnames:** `registry.npmjs.org`, `registry.yarnpkg.com`, `pypi.org`, `files.pythonhosted.org`,
  `repo.packagist.org`, `packagist.org`, `proxy.golang.org`, `sum.golang.org`. Only these: the agent never sees
  other traffic, which is what lets a security team approve it.
- **Routing:** the agent answers these names on the loopback address through the system resolver (on macOS a
  `/etc/resolver` file, on Linux a systemd-resolved domain, on Windows the hosts file or an NRPT rule). It
  translates each registry's paths to Pratique's (`/npm/`, `/pypi/simple/`, `/composer`, `/go`) and adds the
  person's token, which it keeps in the OS keychain.
- **Certificates:** clients expect the registry's certificate, so the agent needs its own certificate authority,
  created on each machine and never shared. A name constraint limits it to the hostnames above, so a stolen key
  can't impersonate any other site. Each runtime has to trust it:

  | Runtime | How it learns to trust the authority |
  |---|---|
  | Node (npm, pnpm, Yarn) | `NODE_EXTRA_CA_CERTS` |
  | pip | `PIP_CERT`, or `REQUESTS_CA_BUNDLE` |
  | uv | `UV_NATIVE_TLS=1`, then the system store |
  | Go | the system store on macOS and Windows; `SSL_CERT_FILE` on Linux |
  | Composer | `cafile` in the global config |

  This is the same work companies already do for Zscaler and Netskope, so the documentation can follow theirs.
- **Bypass:** a person with admin rights can stop the agent or edit the resolver. MDM keeps it installed and
  running, and `doctor` reports to the server so an admin sees machines that dropped out.

## Level 3: network-level agent (later)

A macOS system extension (Network Extension), a Windows Filtering Platform driver, and nftables rules on Linux,
deployed by MDM. It intercepts the same hostnames at the network layer, so editing a file or killing a process
doesn't get around it. It needs an Apple developer account, notarization and Windows driver signing. Build it
when a customer asks for it and pays for it.

## What stays the same

Companies with a secure web gateway don't need levels 2 and 3: redirecting the registry hostnames at the gateway
([Redirect at your web gateway](OPERATIONS.md#redirect-at-your-web-gateway)) does the same job for every machine
on the network, and `pratique-connect` still hands out the tokens.

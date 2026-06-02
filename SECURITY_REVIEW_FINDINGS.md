# Application Security Review Findings

Commit scanned: `9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c`

## 1. Medium: Server-side request forgery via go-import mod repository root

- Severity: Medium
- Primary location: `src/cmd/go/internal/vcs/vcs.go`
- Attacker: Remote module author controlling a custom import domain, or supply-chain attacker adding a `require` on such a module.
- Controlled input: `repo-root` URL in a `<meta name="go-import" content="prefix mod REPO_ROOT">` tag served from the attacker's domain.
- Attack path: With default `GOPROXY=proxy.golang.org,direct`, proxy miss falls back to VCS/meta discovery. `validateRepoRoot()` accepts any `http`/`https` URL without private-IP blocking. For `VCS=mod`, `proxyRepo.getBody()` issues HTTP GETs to the attacker-specified host.
- Impact: Blind/outbound SSRF from the `go` process to cloud metadata endpoints, internal services, or loopback listeners without executing attacker module code.
- Remediation: Block private, loopback, and link-local addresses in `validateRepoRoot()` or apply SSRF protections in `web.Get()` for module fetches.

## 2. Medium: Arbitrary local file read via crafted coverage profile paths

- Severity: Medium
- Primary location: `src/cmd/cover/func.go`
- Attacker: Anyone who can supply a coverage profile file (malicious CI artifact, downloaded `.out` file, PR attachment).
- Controlled input: File path prefix in coverage profile lines (e.g. `../../etc/passwd:1.1,2.2 1 0`).
- Attack path: `cover.ParseProfiles()` parses the path verbatim. `findFile()` returns relative and absolute paths unchanged, bypassing package-directory resolution. `htmlOutput()` / `-func` calls `os.ReadFile(file)`.
- Impact: Path traversal / arbitrary local file read as the user running `go tool cover`; sensitive files exfiltrated into HTML or terminal output.
- Remediation: Reject absolute paths and `..` components in profile filenames; resolve paths only within known package directories.

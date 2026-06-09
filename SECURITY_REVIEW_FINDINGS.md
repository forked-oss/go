# Application Security Review Findings

Scanned commit: `9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c`

## Medium: Server-side request forgery via go-import mod repository root

- **Location:** `src/cmd/go/internal/vcs/vcs.go`
- **Attacker:** Remote module author controlling a custom import domain or supply-chain attacker adding a `require`
- **Controlled input:** `repo-root` URL in `go-import` meta tag served from attacker domain
- **Attack path:** `GOPROXY` direct fallback uses `validateRepoRoot` without private IP blocking; `proxyRepo.getBody` HTTP GETs attacker host
- **Impact:** Blind SSRF from the go process to cloud metadata, internal services, and loopback without executing module code
- **Remediation:** Block private/link-local IP ranges in module metadata fetches, consistent with other SSRF guards

## Medium: Arbitrary local file read via crafted coverage profile paths

- **Location:** `src/cmd/cover/func.go`
- **Attacker:** Anyone who can supply a coverage profile file such as a malicious CI artifact or downloaded `.out` file
- **Controlled input:** File path prefix in coverage profile lines such as `../../etc/passwd:1.1,2.2 1 0`
- **Attack path:** `findFile` returns relative and absolute paths unchanged; `htmlOutput` and `-func` call `os.ReadFile` on attacker path
- **Impact:** Path traversal arbitrary local file read exfiltrated into HTML or terminal output
- **Remediation:** Restrict coverage profile paths to the module tree or reject `..` components

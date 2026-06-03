# Application Security Review

Commit: `9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c`  
Branch: `cursor/application-security-review-116d`

## Findings

### 1. [Medium] Server-side request forgery via go-import mod repository root

- **Location:** `src/cmd/go/internal/vcs/vcs.go`
- **Attacker:** Remote module author controlling a custom import domain or supply-chain attacker adding a `require`
- **Controlled input:** `repo-root` URL in `go-import` meta tag served from attacker domain
- **Attack path:** GOPROXY direct fallback uses `validateRepoRoot` without private IP blocking; `proxyRepo.getBody` HTTP GETs the attacker host.
- **Impact:** Blind SSRF from the `go` process to cloud metadata, internal services, and loopback without executing module code.
- **Remediation:** Block private/link-local/loopback targets in module metadata fetches, mirroring proxy restrictions.

### 2. [Medium] Arbitrary local file read via crafted coverage profile paths

- **Location:** `src/cmd/cover/func.go`
- **Attacker:** Party supplying a coverage profile file (malicious CI artifact or downloaded `.out` file)
- **Controlled input:** File path prefix in coverage profile lines such as `../../etc/passwd:1.1,2.2 1 0`
- **Attack path:** `findFile` returns relative and absolute paths unchanged; `htmlOutput` and `-func` call `os.ReadFile` on the attacker path.
- **Impact:** Path traversal arbitrary local file read exfiltrated into HTML or terminal output.
- **Remediation:** Restrict profile paths to the module/workspace root and reject `..` components.

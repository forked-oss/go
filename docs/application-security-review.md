# Application Security Review

Commit: `9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c`  
Branch: `cursor/application-security-review-7b43`

## Findings

### 1. [Medium] Server-side request forgery via go-import mod repository root

- **Location:** `src/cmd/go/internal/vcs/vcs.go`
- **Attacker:** Remote module author or supply-chain attacker
- **Controlled input:** repo-root URL in go-import meta tag
- **Attack path:** GOPROXY direct fallback HTTP GETs attacker host without private IP blocking
- **Impact:** Blind SSRF to metadata/internal services
- **Remediation:** Block private IPs in validateRepoRoot fetches

### 2. [Medium] Arbitrary local file read via crafted coverage profile paths

- **Location:** `src/cmd/cover/func.go`
- **Attacker:** Party supplying coverage profile file
- **Controlled input:** Path prefix with ../ in profile lines
- **Attack path:** findFile returns paths unchanged; htmlOutput/os.ReadFile opens attacker path
- **Impact:** Path traversal file read
- **Remediation:** Canonicalize and restrict to module root

# Application Security Review — go

Scanned commit: `9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c`

Validated medium, high, and critical findings with end-to-end attack paths.

## 1. [MEDIUM] Server-side request forgery via go-import mod repository root

**Location:** `src/cmd/go/internal/vcs/vcs.go`

**Attacker:** Remote module author controlling custom import domain

**Controlled input:** repo-root URL in go-import meta tag served from attacker domain

**Attack path:** GOPROXY direct fallback uses validateRepoRoot without private IP blocking

**Impact:** Blind SSRF from go process to cloud metadata and internal services

## 2. [MEDIUM] Arbitrary local file read via crafted coverage profile paths

**Location:** `src/cmd/cover/func.go`

**Attacker:** Anyone who can supply a coverage profile file

**Controlled input:** File path prefix in coverage profile lines such as ../../etc/passwd

**Attack path:** findFile returns relative paths unchanged; htmlOutput calls os.ReadFile on attacker path

**Impact:** Path traversal arbitrary local file read exfiltrated into HTML or terminal output

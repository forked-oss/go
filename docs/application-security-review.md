# Application Security Review — go

**Scanned commit:** `9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c`
**Review date:** 2026-06-11 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.

## [MEDIUM] SSRF via go-import mod repository root

- **Location:** `src/cmd/go/internal/vcs/vcs.go`
- **Attacker:** Remote module author
- **Controlled input:** repo-root URL in go-import meta tag
- **Attack path:** GOPROXY direct fallback HTTP GETs attacker URL without private IP blocking
- **Impact:** Blind SSRF to metadata and internal services

## [MEDIUM] Arbitrary local file read via crafted coverage profile paths

- **Location:** `src/cmd/cover/func.go`
- **Attacker:** Coverage profile file supplier
- **Controlled input:** Path prefix with ../ in profile lines
- **Attack path:** findFile passes paths to os.ReadFile unchanged
- **Impact:** Path traversal file read in HTML/terminal output

## [MEDIUM] go test runtime profile path traversal [NEW]

- **Location:** `src/testing/testing.go`
- **Attacker:** Makefile/CI script author
- **Controlled input:** -cpuprofile=../../../../path
- **Attack path:** toOutputDir concatenates without normalizing .. segments
- **Impact:** Arbitrary file create/overwrite during go test

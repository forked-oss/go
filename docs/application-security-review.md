# Application Security Review

**Repository:** go  
**Scanned commit:** `9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c`  
**Review date:** 2026-06-20

## Summary

This document records validated medium vulnerabilities with concrete end-to-end attack paths identified in the Go toolchain.

## Findings

### 1. Server-side request forgery via go-import mod repository root

- **Severity:** Medium
- **Location:** `src/cmd/go/internal/vcs/vcs.go`
- **Attacker:** Remote module author controlling custom import domain or supply-chain attacker adding `require`
- **Controlled input:** `repo-root` URL in `go-import` meta tag served from attacker domain
- **Attack path:** `GOPROXY` direct fallback uses `validateRepoRoot` without private IP blocking; `proxyRepo.getBody` HTTP GETs attacker host
- **Impact:** Blind SSRF from go process to cloud metadata, internal services, and loopback without executing module code
- **Remediation:** Block private and loopback addresses in module metadata fetch paths

### 2. Arbitrary local file read via crafted coverage profile paths

- **Severity:** Medium
- **Location:** `src/cmd/cover/func.go`
- **Attacker:** Anyone who can supply a coverage profile file such as malicious CI artifact or downloaded `.out` file
- **Controlled input:** File path prefix in coverage profile lines such as `../../etc/passwd:1.1,2.2 1 0`
- **Attack path:** `findFile` returns relative and absolute paths unchanged; `htmlOutput` and `-func` call `os.ReadFile` on attacker path
- **Impact:** Path traversal arbitrary local file read exfiltrated into HTML or terminal output
- **Remediation:** Reject path traversal sequences and restrict coverage profile paths to the module workspace

### 3. Memory exhaustion via unbounded GOPROXY HTTP response bodies (NEW)

- **Severity:** Medium
- **Location:** `src/cmd/go/internal/modfetch/proxy.go`
- **Attacker:** Operator of a module source the `go` command contacts during `go get` or `go mod download`
- **Controlled input:** Multi-gigabyte HTTP response bodies for `@v/*.mod`, `@v/*.info`, `@v/list`, or `@latest`
- **Attack path:** `proxyRepo.getBytes` calls `io.ReadAll(body)` with no size cap, unlike zip downloads which use `io.LimitedReader` with `codehost.MaxZipFile`
- **Impact:** Denial of service via memory exhaustion on machines running `go get` or `go mod download`
- **Remediation:** Apply size limits to all proxy artifact downloads, consistent with zip handling

### 4. MaxGoMod size limit not enforced for VCS ReadFile enabling unbounded go.mod reads (NEW)

- **Severity:** Medium
- **Location:** `src/cmd/go/internal/modfetch/codehost/git.go`
- **Attacker:** Operator of a git repository used during module resolution and download
- **Controlled input:** Very large `go.mod` or other blob returned by `git cat-file`
- **Attack path:** `gitRepo.ReadFile` accepts `maxSize` but never checks it; `runGit` buffers all stdout via `bytes.Buffer` with a TODO noting missing output limits
- **Impact:** Denial of service via memory exhaustion during module fetch
- **Remediation:** Enforce `maxSize` in `ReadFile` and cap `runGit` stdout

### 5. Memory exhaustion via unbounded git ls-remote output during module version discovery (NEW)

- **Severity:** Medium
- **Location:** `src/cmd/go/internal/modfetch/codehost/git.go`
- **Attacker:** Operator of a malicious git HTTP/HTTPS remote
- **Controlled input:** Millions of fake branches or tags returned by `git ls-remote`
- **Attack path:** `loadRefs` runs `git ls-remote`, buffers full stdout in memory, and parses all refs into a map with no ref-count or byte limit
- **Impact:** Denial of service via memory exhaustion and extreme CPU parsing
- **Remediation:** Cap `ls-remote` output size and ref count before parsing

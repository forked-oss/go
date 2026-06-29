# Application Security Review Findings

**Scanned commit:** `9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c`
**Review date:** 2026-06-28 (scheduled automation)

Validated medium, high, and critical issues with end-to-end attack paths.

## Server-side request forgery via go-import mod repository root

- **Severity:** medium
- **Location:** `src/cmd/go/internal/vcs/vcs.go`
- **Attacker:** Remote module author controlling custom import domain or supply-chain attacker adding require
- **Controlled input:** repo-root URL in go-import meta tag served from attacker domain
- **Attack path:** GOPROXY direct fallback uses validateRepoRoot without private IP blocking; proxyRepo.getBody HTTP GETs attacker host
- **Impact:** Blind SSRF from go process to cloud metadata internal services and loopback without executing module code

## Arbitrary local file read via crafted coverage profile paths

- **Severity:** medium
- **Location:** `src/cmd/cover/func.go`
- **Attacker:** Anyone who can supply a coverage profile file such as malicious CI artifact or downloaded out file
- **Controlled input:** File path prefix in coverage profile lines such as ../../etc/passwd:1.1,2.2 1 0
- **Attack path:** findFile returns relative and absolute paths unchanged; htmlOutput and -func call os.ReadFile on attacker path
- **Impact:** Path traversal arbitrary local file read exfiltrated into HTML or terminal output

## Memory exhaustion via unbounded GOPROXY HTTP response bodies

- **Severity:** medium
- **Location:** `src/cmd/go/internal/modfetch/proxy.go`
- **Attacker:** Operator of a module source the go command contacts during go get or go mod download
- **Controlled input:** Multi-gigabyte HTTP response bodies for @v/*.mod @v/*.info @v/list or @latest
- **Attack path:** proxyRepo.getBytes calls io.ReadAll body with no size cap unlike zip downloads which use io.LimitedReader with codehost.MaxZipFile
- **Impact:** Denial of service via memory exhaustion on machines running go get or go mod download

## MaxGoMod size limit not enforced for VCS ReadFile enabling unbounded go.mod reads

- **Severity:** medium
- **Location:** `src/cmd/go/internal/modfetch/codehost/git.go`
- **Attacker:** Operator of a git repository used during module resolution and download
- **Controlled input:** Very large go.mod or other blob returned by git cat-file
- **Attack path:** gitRepo.ReadFile accepts maxSize but never checks it; runGit buffers all stdout via bytes.Buffer with no output limit
- **Impact:** Denial of service via memory exhaustion during module fetch

## Memory exhaustion via unbounded git ls-remote output during module version discovery

- **Severity:** medium
- **Location:** `src/cmd/go/internal/modfetch/codehost/git.go`
- **Attacker:** Operator of a malicious git HTTP or HTTPS remote
- **Controlled input:** Millions of fake branches or tags returned by git ls-remote
- **Attack path:** loadRefs runs git ls-remote buffers full stdout in memory and parses all refs into a map with no ref-count or byte limit
- **Impact:** Denial of service via memory exhaustion and extreme CPU parsing

## Memory exhaustion via unbounded git archive output in ReadZip

- **Severity:** high
- **Location:** `src/cmd/go/internal/modfetch/codehost/git.go`
- **Attacker:** Malicious Git module publisher or compromised Git server when the victim fetches via VCS direct
- **Controlled input:** Repository tree at the requested revision with very large archived content
- **Attack path:** ReadZip ignores maxSize and buffers full git archive stdout in memory via runGit before any downstream LimitedReader applies
- **Impact:** Denial of service via memory exhaustion during go get or go mod download

## Memory exhaustion and hang via unbounded go-import HTML discovery fetch

- **Severity:** medium
- **Location:** `src/cmd/go/internal/vcs/vcs.go`
- **Attacker:** Operator of a custom import domain serving go-import meta tags
- **Controlled input:** Unbounded or slow HTTP response body to go-get discovery URL
- **Attack path:** repoRootForImportDynamic uses securityPreservingDefaultClient with no timeout; parseMetaGoImports streams until head or body end with no byte cap
- **Impact:** Denial of service via memory exhaustion or hung go process during module path discovery

## Pprof profile path traversal enables arbitrary file write via toOutputDir

- **Severity:** medium
- **Location:** `src/testing/testing.go`
- **Attacker:** Caller who can pass flags to a test binary or influence CI test invocation
- **Controlled input:** -test.outputdir combined with -test.cpuprofile, -test.memprofile, or similar flags containing ../ traversal such as ../../.ssh/authorized_keys
- **Attack path:** toOutputDir joins relative profile paths to outputDir via fmt.Sprintf without filepath.Clean; os.Create writes profiling output to attacker-controlled locations outside the intended output directory
- **Impact:** Arbitrary file write wherever the test process has write permission

## VCS ReadFile ignores maxSize for non-git backends enabling unbounded reads

- **Severity:** medium
- **Location:** `src/cmd/go/internal/modfetch/codehost/vcs.go`
- **Attacker:** Operator of malicious SVN Fossil or Hg server backing a module
- **Controlled input:** Very large file blob returned by VCS readFile command
- **Attack path:** vcsRepo.ReadFile accepts maxSize but never checks it; Run buffers entire VCS readFile stdout with no size limit
- **Impact:** Memory exhaustion during go get or go mod download via non-git VCS backends

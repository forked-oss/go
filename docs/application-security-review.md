# Application Security Review

Automated security findings for **go**.

- **Generated:** 2026-06-24 02:00 UTC
- **Active findings:** 7

## Summary

| Severity | Count |
|----------|------:|
| high | 1 |
| medium | 6 |

## Findings

### 1. Memory exhaustion via unbounded git archive output in ReadZip

- **Severity:** high
- **Status:** active
- **Location:** src/cmd/go/internal/modfetch/codehost/git.go
- **Commit:** 9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c
- **Detected (PST):** 2026-06-23T19:00:18-07:00
- **Attacker:** Malicious Git module publisher or compromised Git server when the victim fetches via VCS direct (`GOPROXY=direct` or proxy fallback)
- **Controlled input:** Repository tree at the requested revision (file count and size in the archived subtree)
- **Attack path:** `(*codeRepo).Zip` calls `gitRepo.ReadZip` with `maxSize = codehost.MaxZipFile` (500 MiB), but `ReadZip` ignores `maxSize` and runs `git archive --format=zip`, buffering all stdout via `runGit` into memory before any downstream `io.LimitedReader` can apply
- **Impact:** Process memory exhaustion (OOM / crash) on machines running `go get` or `go mod download`; denial of service
- **Remediation:** Enforce `maxSize` during `git archive` output collection (e.g. `io.LimitedReader` in `run`) before materializing the zip buffer

### 2. Server-side request forgery via go-import mod repository root

- **Severity:** medium
- **Status:** active
- **Location:** src/cmd/go/internal/vcs/vcs.go
- **Commit:** 9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c
- **Detected (PST):** 2026-06-01T23:18:16-07:00
- **Attacker:** Remote module author controlling custom import domain or supply-chain attacker adding require
- **Controlled input:** repo-root URL in go-import meta tag served from attacker domain
- **Attack path:** GOPROXY direct fallback uses validateRepoRoot without private IP blocking; proxyRepo.getBody HTTP GETs attacker host
- **Impact:** Blind SSRF from go process to cloud metadata internal services and loopback without executing module code

### 3. Arbitrary local file read via crafted coverage profile paths

- **Severity:** medium
- **Status:** active
- **Location:** src/cmd/cover/func.go
- **Commit:** 9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c
- **Detected (PST):** 2026-06-01T23:18:16-07:00
- **Attacker:** Anyone who can supply a coverage profile file such as malicious CI artifact or downloaded out file
- **Controlled input:** File path prefix in coverage profile lines such as ../../etc/passwd:1.1,2.2 1 0
- **Attack path:** findFile returns relative and absolute paths unchanged; htmlOutput and -func call os.ReadFile on attacker path
- **Impact:** Path traversal arbitrary local file read exfiltrated into HTML or terminal output

### 4. Memory exhaustion via unbounded GOPROXY HTTP response bodies

- **Severity:** medium
- **Status:** active
- **Location:** src/cmd/go/internal/modfetch/proxy.go
- **Commit:** 9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c
- **Detected (PST):** 2026-06-20T19:32:54-07:00
- **Reported:** https://github.com/forked-oss/go/pull/30
- **Attacker:** Operator of a module source the go command contacts during go get or go mod download
- **Controlled input:** Multi-gigabyte HTTP response bodies for @v/*.mod @v/*.info @v/list or @latest
- **Attack path:** proxyRepo.getBytes calls io.ReadAll body with no size cap unlike zip downloads which use io.LimitedReader with codehost.MaxZipFile
- **Impact:** Denial of service via memory exhaustion on machines running go get or go mod download

### 5. MaxGoMod size limit not enforced for VCS ReadFile enabling unbounded go.mod reads

- **Severity:** medium
- **Status:** active
- **Location:** src/cmd/go/internal/modfetch/codehost/git.go
- **Commit:** 9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c
- **Detected (PST):** 2026-06-20T19:32:54-07:00
- **Reported:** https://github.com/forked-oss/go/pull/30
- **Attacker:** Operator of a git repository used during module resolution and download
- **Controlled input:** Very large go.mod or other blob returned by git cat-file
- **Attack path:** gitRepo.ReadFile accepts maxSize but never checks it; runGit buffers all stdout via bytes.Buffer with no output limit
- **Impact:** Denial of service via memory exhaustion during module fetch

### 6. Memory exhaustion via unbounded git ls-remote output during module version discovery

- **Severity:** medium
- **Status:** active
- **Location:** src/cmd/go/internal/modfetch/codehost/git.go
- **Commit:** 9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c
- **Detected (PST):** 2026-06-20T19:32:54-07:00
- **Reported:** https://github.com/forked-oss/go/pull/30
- **Attacker:** Operator of a malicious git HTTP or HTTPS remote
- **Controlled input:** Millions of fake branches or tags returned by git ls-remote
- **Attack path:** loadRefs runs git ls-remote buffers full stdout in memory and parses all refs into a map with no ref-count or byte limit
- **Impact:** Denial of service via memory exhaustion and extreme CPU parsing

### 7. Memory exhaustion and hang via unbounded go-import HTML discovery fetch

- **Severity:** medium
- **Status:** active
- **Location:** src/cmd/go/internal/vcs/vcs.go
- **Commit:** 9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c
- **Detected (PST):** 2026-06-23T19:00:18-07:00
- **Attacker:** Operator of a custom import domain serving go-import meta tags
- **Controlled input:** HTTP response body to `https://<host>/<path>?go-get=1` (and prefix-verification fetch to the declared prefix)
- **Attack path:** `repoRootForImportDynamic` / `metaImportsForPrefix` call `web.Get` using `securityPreservingDefaultClient` (no request timeout); `parseMetaGoImports` streams via `xml.Decoder` until `</head>`, `<body>`, or EOF with no byte cap, allowing multi-gigabyte or indefinitely open `<head>` responses
- **Impact:** Denial of service via memory exhaustion or hung `go` process during module path discovery, before checksum/proxy protections apply
- **Remediation:** Add response body size limits and request timeouts to module discovery HTTP fetches; abort parsing after a bounded byte count

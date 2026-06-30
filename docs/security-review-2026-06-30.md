# Security Review — 2026-06-30

Commit scanned: `9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c`

## New findings (this scan)

### Medium: Memory exhaustion via unbounded SVN list --xml output during ReadZip

- **Location:** `src/cmd/go/internal/modfetch/codehost/svn.go`
- **Attack path:** `svnReadZip` runs `svn list --recursive --xml` and buffers full stdout via `Run` with no size cap
- **Remediation:** Cap `svn list` output size before XML parsing

### Medium: Disk exhaustion via unbounded Mercurial archive output in ReadZip

- **Location:** `src/cmd/go/internal/modfetch/codehost/vcs.go`
- **Attack path:** Mercurial `ReadZip` runs `hg archive` to a temp file with no `maxSize` enforcement
- **Remediation:** Apply `limitedWriter` or equivalent size cap to hg archive output

### Medium: Memory exhaustion via unbounded hg tags and branches output

- **Location:** `src/cmd/go/internal/modfetch/codehost/vcs.go`
- **Attack path:** `loadTags`/`loadBranches` buffer full `hg` stdout with no ref-count or byte limit
- **Remediation:** Cap hg tags/branches output similar to git ls-remote limits

## Previously reported findings (12 total in tracker)

Includes go-import SSRF, coverage profile path traversal, GOPROXY/git/VCS memory exhaustion issues, pprof path traversal, and non-git ReadFile maxSize bypass.

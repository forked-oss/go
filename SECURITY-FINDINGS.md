# Application Security Review — go

**Scan commit:** `9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c`  
**Review date:** 2026-07-03 (PST)

No new findings this scan.

## Active findings inventory

| Severity | Location | Title |
|----------|----------|-------|
| medium | src/cmd/go/internal/vcs/vcs.go | Server-side request forgery via go-import mod repository root |
| medium | src/cmd/cover/func.go | Arbitrary local file read via crafted coverage profile paths |
| medium | src/cmd/go/internal/modfetch/proxy.go | Memory exhaustion via unbounded GOPROXY HTTP response bodies |
| medium | src/cmd/go/internal/modfetch/codehost/git.go | MaxGoMod size limit not enforced for VCS ReadFile enabling unbounded go.mod reads |
| medium | src/cmd/go/internal/modfetch/codehost/git.go | Memory exhaustion via unbounded git ls-remote output during module version discovery |
| high | src/cmd/go/internal/modfetch/codehost/git.go | Memory exhaustion via unbounded git archive output in ReadZip |
| medium | src/cmd/go/internal/vcs/vcs.go | Memory exhaustion and hang via unbounded go-import HTML discovery fetch |
| medium | src/testing/testing.go | Pprof profile path traversal enables arbitrary file write via toOutputDir |
| medium | src/cmd/go/internal/modfetch/codehost/vcs.go | VCS ReadFile ignores maxSize for non-git backends enabling unbounded reads |
| medium | src/cmd/go/internal/modfetch/codehost/svn.go | Memory exhaustion via unbounded SVN list --xml output during ReadZip |
| medium | src/cmd/go/internal/modfetch/codehost/vcs.go | Disk exhaustion via unbounded Mercurial archive output in ReadZip |
| medium | src/cmd/go/internal/modfetch/codehost/vcs.go | Memory exhaustion via unbounded hg tags and branches output during version discovery |

Findings tracked in automation memory (`go---flagged-vulnerabilities.json`).

# Security Review — 2026-07-01

Commit scanned: `9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c`

**Findings:** 12 (no new findings in this scan)

## All tracked findings

- **Medium:** Server-side request forgery via go-import mod repository root
- **High:** Arbitrary local file read via crafted coverage profile paths
- **Medium:** Memory exhaustion via unbounded GOPROXY HTTP response bodies
- **High:** MaxGoMod size limit not enforced for VCS ReadFile enabling unbounded go.mod reads
- **Medium:** Memory exhaustion via unbounded git ls-remote output during module version discovery
- **Medium:** Memory exhaustion via unbounded git archive output in ReadZip
- **Medium:** Memory exhaustion and hang via unbounded go-import HTML discovery fetch
- **High:** Pprof profile path traversal enables arbitrary file write via toOutputDir
- **Medium:** VCS ReadFile ignores maxSize for non-git backends enabling unbounded reads
- **Medium:** Memory exhaustion via unbounded SVN list --xml output during ReadZip
- **High:** Disk exhaustion via unbounded Mercurial archive output in ReadZip
- **Medium:** Memory exhaustion via unbounded hg tags and branches output during version discovery

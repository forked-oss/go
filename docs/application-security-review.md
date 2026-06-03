# Application Security Review — go

**Scan date:** 2026-06-02 (Pacific)
**Commit:** `9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c`
**Branch:** `cursor/application-security-review-126f`

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer tracking; follow each project's security disclosure process before public discussion.

## 1. [MEDIUM] Server-side request forgery via go-import mod repository root

- **Location:** `src/cmd/go/internal/vcs/vcs.go`
- **Impact:** Blind SSRF from go process to internal services and metadata

## 2. [MEDIUM] Arbitrary local file read via crafted coverage profile paths

- **Location:** `src/cmd/cover/func.go`
- **Impact:** Path traversal arbitrary local file read in HTML or terminal output

## Remediation priorities

Address high-severity items first. Each finding should be verified on the scanned commit before patch design.

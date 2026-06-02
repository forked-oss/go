# Application Security Review — go

**Scanned commit:** `9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c`
**Review date:** 2026-06-02 (scheduled cron)
**Branch:** `cursor/application-security-review-bcf6`

## Summary

This review documents **2** validated finding(s) at medium severity or above.

## 1. [MEDIUM] Server-side request forgery via go-import mod repository root

**Location:** `src/cmd/go/internal/vcs/vcs.go`

**Attacker:** Remote module author or supply-chain attacker adding require

**Controlled input:** repo-root URL in go-import meta tag

**Attack path:** GOPROXY direct fallback uses validateRepoRoot without private IP blocking

**Impact:** Blind SSRF from go process to internal services and metadata

## 2. [MEDIUM] Arbitrary local file read via crafted coverage profile paths

**Location:** `src/cmd/cover/func.go`

**Attacker:** Anyone who can supply a coverage profile file

**Controlled input:** File path prefix in coverage profile lines with ../ traversal

**Attack path:** findFile returns relative paths unchanged; htmlOutput reads attacker path

**Impact:** Path traversal arbitrary local file read

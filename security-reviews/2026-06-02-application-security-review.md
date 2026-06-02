# Application Security Review — go

**Scanned commit:** `9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c`  
**Review date:** 2026-06-02 (scheduled cron)  
**Branch:** `cursor/application-security-review-1987`

## Summary

This review documents **2** validated finding(s) at medium severity or above.

## 1. [MEDIUM] Server-side request forgery via go-import mod repository root

**Location:** `src/cmd/go/internal/vcs/vcs.go`

**Attacker:** Remote module author

**Controlled input:** repo-root URL in go-import meta tag

**Attack path:** GOPROXY direct fallback HTTP GETs attacker host without private IP blocking

**Impact:** Blind SSRF


## 2. [MEDIUM] Arbitrary local file read via crafted coverage profile paths

**Location:** `src/cmd/cover/func.go`

**Attacker:** Supplier of coverage profile file

**Controlled input:** Path prefix like ../../etc/passwd in profile

**Attack path:** findFile returns paths unchanged; htmlOutput reads attacker path

**Impact:** Path traversal file read


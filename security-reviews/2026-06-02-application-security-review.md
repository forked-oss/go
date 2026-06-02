# Application Security Review — go

**Scanned commit:** `9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c`  
**Review date:** 2026-06-02 (scheduled cron)  
**Branch:** `cursor/application-security-review-0a64`

## Summary

This review documents **2** validated finding(s) at medium severity or above.

## 1. [MEDIUM] Server-side request forgery via go-import mod repository root

**Location:** `src/cmd/go/internal/vcs/vcs.go`

**Attacker:** Remote module author controlling custom import domain

**Controlled input:** repo-root URL in go-import meta tag

**Attack path:** GOPROXY direct fallback uses validateRepoRoot without private IP blocking; proxyRepo.getBody HTTP GETs attacker host

**Impact:** Blind SSRF from go process to internal services and metadata

**Remediation:** Block private/link-local IPs in module fetch URLs

## 2. [MEDIUM] Arbitrary local file read via crafted coverage profile paths

**Location:** `src/cmd/cover/func.go`

**Attacker:** Party supplying a coverage profile file

**Controlled input:** File path prefix in profile lines such as ../../etc/passwd:1.1,2.2 1 0

**Attack path:** findFile returns paths unchanged; htmlOutput and -func call os.ReadFile on attacker path

**Impact:** Path traversal local file read in HTML or terminal output

**Remediation:** Restrict reads to module root or sanitize paths

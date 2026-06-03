# Application Security Review — Go

**Commit:** `9936a78b78c7b64c83d0d13e8d7c93a88bc1a83c`  
**Scanned:** 2026-06-02

## Findings

### 1. [MEDIUM] SSRF via go-import mod repository root

**Location:** `src/cmd/go/internal/vcs/vcs.go`  
**Attacker:** Remote module author controlling custom import domain  
**Controlled input:** `repo-root` URL in go-import meta tag  
**Attack path:** GOPROXY direct fallback HTTP GETs attacker host without private IP blocking  
**Impact:** Blind SSRF to metadata and internal services

### 2. [MEDIUM] Arbitrary local file read via crafted coverage profile paths

**Location:** `src/cmd/cover/func.go`  
**Attacker:** Party supplying a malicious coverage profile file  
**Controlled input:** Path prefix in coverage profile lines  
**Attack path:** `findFile` returns attacker paths unchanged; `htmlOutput` and `-func` call `os.ReadFile`  
**Impact:** Path traversal local file read in HTML or terminal output

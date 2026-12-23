"""Bounded GitHub snapshot collection and conservative documentary checks."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

VERSION = "0.1.0"
CRITERIA = (
    "open_source", "active_maintenance", "local_execution",
    "macos_arm64", "no_mandatory_api_keys", "no_mandatory_cloud",
    "zero_additional_cost", "security_screening",
)
MAX_FILES = 24
MAX_FILE = 64 * 1024
MAX_BYTES = 512 * 1024
MAX_RESPONSE = 2 * 1024 * 1024
MAINTENANCE_DAYS = 180
LICENSES = frozenset({
    "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD",
    "GPL-2.0", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0", "GPL-3.0-only",
    "GPL-3.0-or-later", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only",
    "LGPL-3.0-or-later", "AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later",
    "MPL-2.0", "EPL-2.0", "Unlicense", "BSL-1.0", "Zlib", "Artistic-2.0",
})
IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\Z")
SHA = re.compile(r"[0-9a-f]{40}\Z")
TEXT_EXTS = frozenset({
    ".md", ".txt", ".json", ".toml", ".yaml", ".yml", ".py", ".js", ".mjs",
    ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh", ".rb", ".go",
    ".rs", ".java", ".kt", ".swift", ".html", ".css", ".xml", ".ini", ".cfg",
    ".lock", ".sql", ".ps1", ".bat", ".cmd", ".c", ".h", ".cpp", ".cs",
    ".env", ".gitignore", ".gitattributes", ".dockerignore", ".editorconfig",
})
TEXT_NAMES = frozenset({"license", "copying", "dockerfile", "makefile", "gemfile",
                        "readme", "requirements", "procfile", ".gitignore"})
class RepoError(Exception):
    def __init__(self, message, status=502):
        super().__init__(message)
        self.status = status

def parse_repo(value: str) -> str:
    if not isinstance(value, str) or len(value) > 250:
        raise RepoError("Expected owner/repo or a github.com repository URL", 400)
    if value.startswith("https://"):
        u = urlsplit(value)
        if u.netloc.lower() != "github.com" or u.query or u.fragment:
            raise RepoError("Only canonical HTTPS github.com repository URLs are accepted", 400)
        value = u.path.strip("/")
    parts = value.rstrip("/").split("/")
    if len(parts) != 2:
        raise RepoError("Expected exactly owner/repo", 400)
    if parts[1].endswith(".git"):
        parts[1] = parts[1][:-4]
    if not all(IDENT.fullmatch(p) and p not in (".", "..") for p in parts):
        raise RepoError("Invalid repository identifier", 400)
    return "/".join(parts)

def parse_criteria(value: str | None) -> tuple[str, ...]:
    if not value:
        return CRITERIA
    selected = tuple(dict.fromkeys(s.strip() for s in value.split(",") if s.strip()))
    if not selected or any(s not in CRITERIA for s in selected):
        raise RepoError("Unknown or empty criteria; see /v1/criteria", 400)
    # Security screening cannot be excluded from a gate decision.
    return tuple(dict.fromkeys((*selected, "security_screening")))

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

class GitHub:
    """Only make HTTPS GETs to the fixed API host; never follow redirects."""
    def __init__(self, token=None, deadline=25):
        self.token = token
        self.end = time.monotonic() + deadline
        self.opener = build_opener(NoRedirect())
        self.remaining = None
        self.calls = 0

    def get(self, route):
        if not route.startswith("/repos/") or any(c in route for c in ("\r", "\n")):
            raise RepoError("Internal route rejected")
        wait = min(7, self.end - time.monotonic())
        if wait <= 0 or self.calls >= MAX_FILES + 3:
            raise RepoError("Upstream request budget exhausted", 503)
        headers = {"Accept":"application/vnd.github+json",
                   "User-Agent":"RepoFit/0.1",
                   "X-GitHub-Api-Version":"2022-11-28"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        self.calls += 1
        try:
            with self.opener.open(Request("https://api.github.com" + route, headers=headers), timeout=wait) as res:
                self.remaining = res.headers.get("X-RateLimit-Remaining")
                raw = res.read(MAX_RESPONSE + 1)
            if len(raw) > MAX_RESPONSE:
                raise RepoError("Upstream response exceeds inspection limit", 503)
            obj = json.loads(raw)
            if not isinstance(obj, dict):
                raise RepoError("Unexpected upstream response")
            return obj
        except HTTPError as exc:
            if exc.code == 404:
                raise RepoError("Repository or resource unavailable", 404) from None
            if exc.code in (403, 429):
                raise RepoError("GitHub rate limit or access restriction; retry later", 503) from None
            raise RepoError(f"GitHub returned HTTP {exc.code}", 502) from None
        except (URLError, TimeoutError, ValueError):
            raise RepoError("Could not retrieve valid GitHub data", 502) from None

def safe_path(path):
    if not isinstance(path, str) or len(path) > 500 or "\\" in path or "\x00" in path:
        return False
    p = PurePosixPath(path)
    return bool(p.parts) and not p.is_absolute() and p.as_posix() == path and all(
        part.lower() not in ("", ".", "..", ".git") and ":" not in part and not any(ord(c)<32 for c in part)
        for part in p.parts
    )

def is_text(path):
    p = PurePosixPath(path.lower())
    return p.suffix in TEXT_EXTS or p.name in TEXT_NAMES or p.name.startswith(("readme.", "license.", "dockerfile."))

def priority(item):
    path = item["path"].lower()
    name = PurePosixPath(path).name
    return (0 if name == "skill.md" else 1 if name.startswith(("readme", "license")) else
            2 if name in {"package.json","pyproject.toml","requirements.txt","dockerfile","makefile"} else
            3 if path.startswith(".github/") or name.endswith((".sh",".ps1")) else 4, path)

def snapshot(repo, api):
    root = "/repos/" + repo
    meta = api.get(root)
    if meta.get("private") is not False:
        raise RepoError("Only explicitly public repositories are supported", 403)
    branch = meta.get("default_branch")
    if not isinstance(branch, str) or not branch:
        raise RepoError("Repository has no default branch", 422)
    commit = api.get(root + "/commits/" + quote(branch, safe=""))
    sha = commit.get("sha", "")
    tree_sha = (commit.get("commit") or {}).get("tree", {}).get("sha", "")
    if not SHA.fullmatch(sha) or not SHA.fullmatch(tree_sha):
        raise RepoError("Could not pin a valid commit")
    tree = api.get(root + "/git/trees/" + tree_sha + "?recursive=1")
    entries = tree.get("tree")
    if not isinstance(entries, list):
        raise RepoError("Unexpected tree format")
    incomplete = []
    if tree.get("truncated") is not False:
        incomplete.append("GitHub tree truncated or truncation status unavailable")
    selected = []
    eligible = 0
    file_data = {}
    total = 0
    files = [e for e in entries if isinstance(e, dict) and e.get("type") != "tree"]
    skill_paths = []
    seen_paths = set()
    for e in files:
        p = e.get("path")
        if not safe_path(p):
            incomplete.append("Unsafe or unsupported path")
            continue
        if p.casefold() in seen_paths:
            incomplete.append(f"Case-insensitive path collision: {p}")
            continue
        seen_paths.add(p.casefold())
        if PurePosixPath(p).name == "SKILL.md":
            skill_paths.append(p)
        if e.get("type") != "blob" or e.get("mode") not in {"100644","100755"}:
            incomplete.append(f"Unsupported symlink/submodule/object: {p}")
            continue
        size = e.get("size")
        if not isinstance(size, int) or size < 0 or size > MAX_FILE or not is_text(p):
            incomplete.append(f"Unsupported or oversized file: {p}")
            continue
        if not SHA.fullmatch(str(e.get("sha", ""))):
            incomplete.append(f"Missing blob SHA: {p}")
            continue
        selected.append(e)
        eligible += 1
    for e in sorted(selected, key=priority):
        path = e["path"]
        if len(file_data) >= MAX_FILES or total + e["size"] > MAX_BYTES:
            incomplete.append("File or byte budget exceeded")
            break
        try:
            blob = api.get(root + "/git/blobs/" + e["sha"])
            if blob.get("encoding") != "base64" or not isinstance(blob.get("content"), str):
                raise ValueError("unexpected encoding")
            raw = base64.b64decode("".join(blob["content"].split()), validate=True)
            actual = hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()
            if len(raw) != e["size"] or len(raw)>MAX_FILE or actual != e["sha"]:
                raise ValueError("blob integrity mismatch")
            if b"\x00" in raw:
                raise ValueError("binary content")
            txt = raw.decode("utf-8")
            file_data[path] = txt
            total += len(raw)
        except (RepoError, ValueError, UnicodeError):
            incomplete.append(f"Could not inspect verified UTF-8 blob: {path}")
            if isinstance(api.remaining, str) and api.remaining == "0":
                break
    return {"repository": repo, "metadata": meta, "commit": sha, "tree": tree_sha,
            "files": file_data, "skill_paths": skill_paths,
            "coverage": {"objects": len(files), "eligible_text_files": eligible,
                         "inspected_text_files": len(file_data), "inspected_bytes": total,
                         "complete": not incomplete and len(file_data)==len(files),
                         "limitations": list(dict.fromkeys(incomplete))[:20],
                         "limitation_count": len(incomplete)}}

def evidence(snap, path, detail, line=None):
    if path == "(metadata)":
        url = f"https://github.com/{snap['repository']}"
    else:
        url = f"https://github.com/{snap['repository']}/blob/{snap['commit']}/{quote(path, safe='/')}"
        if line:
            url += f"#L{line}"
    result = {"source":path, "url":url, "detail":detail[:240]}
    if line:
        result["line"] = line
    return result

def result(status, reason, evidences=(), **extra):
    return {"status":status,"reason":reason,"evidence":list(evidences),**extra}

def matches(snap, pattern, docs_only=False):
    found = []
    compiled = re.compile(pattern, re.I)
    for path, content in snap["files"].items():
        if docs_only and not path.lower().endswith((".md",".txt")):
            continue
        for n,line in enumerate(content.splitlines(),1):
            if compiled.search(line):
                # Don't echo arbitrary source text; report matching category and location.
                found.append(evidence(snap,path,"Matched documentary signal; review context.",n))
                if len(found)>=8:
                    return found
    return found

def documentary(snap, positive, negative, name):
    pos = matches(snap, positive, True) if positive else []
    neg = matches(snap, negative, True) if negative else []
    if pos and neg:
        return result("UNKNOWN",f"Conflicting documentation about {name}.",[*pos,*neg])
    if neg:
        return result("FAIL",f"Documentation indicates an incompatible requirement for {name}; review context.",neg)
    if pos:
        return result("PASS",f"Documentation explicitly claims {name}; runtime not tested.",pos,level="documented_only")
    return result("UNKNOWN",f"No decisive documentary evidence for {name}.")

RISK_RULES = {
    "REMOTE_PIPE_SHELL": r"\b(?:curl|wget)\b[^\n|]{0,400}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b",
    "DISABLE_MAC_SECURITY": r"\b(?:spctl\s+--master-disable|csrutil\s+disable)\b",
    "DYNAMIC_CODE_DECODE": r"\b(?:eval|exec)\s*\(\s*(?:base64\.|atob\s*\()",
}
def static_signals(snap):
    alerts = []
    for rule, pattern in RISK_RULES.items():
        for ev in matches(snap, pattern):
            alerts.append({"rule": rule, "severity": "REVIEW", "evidence":ev})
    return alerts

def cisco_driver(snap, scanner_path=None, runner=subprocess.run):
    """Call only an operator-selected trusted scanner on bounded copied skill files."""
    source = "https://github.com/cisco-ai-defense/skill-scanner"
    skills = snap["skill_paths"]
    if not skills:
        return {"driver":"cisco-ai-defense/skill-scanner","state":"NOT_APPLICABLE",
                "source":source,"reason":"No SKILL.md found in the enumerated tree."}
    if not scanner_path:
        return {"driver":"cisco-ai-defense/skill-scanner","state":"UNKNOWN",
                "source":source,"reason":"Trusted scanner executable not configured."}
    try:
        exe = Path(scanner_path)
        if not exe.is_absolute() or not exe.is_file() or not os.access(exe,os.X_OK):
            raise ValueError("scanner executable must be an absolute executable path")
        if not snap["coverage"]["complete"]:
            raise ValueError("snapshot incomplete; refusing to scan a misleading partial skill")
        if len(skills)>4:
            raise ValueError("skill count exceeds driver budget")
        outputs = []
        with tempfile.TemporaryDirectory(prefix="repofit-scan-") as tmp:
            work = Path(tmp) / "snapshot"
            work.mkdir()
            for p, txt in snap["files"].items():
                if not safe_path(p):
                    raise ValueError("unsafe path")
                f = work / p
                f.parent.mkdir(parents=True,exist_ok=True)
                f.write_text(txt,encoding="utf-8")
            # No inherited tokens or provider keys; no LLM, upload or optional network analyzer flags.
            env={"PATH":"/usr/bin:/bin","HOME":tmp,"LANG":"C.UTF-8","TMPDIR":tmp}
            for p in skills:
                directory = work / PurePosixPath(p).parent
                with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as err:
                    completed = runner([str(exe),"scan",str(directory),"--format","json"],
                                       cwd=tmp, env=env, stdout=output, stderr=err,
                                       timeout=15, check=False)
                    if completed.returncode != 0:
                        raise ValueError("scanner returned an error")
                    output.seek(0)
                    raw = output.read(MAX_RESPONSE+1)
                    if len(raw)>MAX_RESPONSE:
                        raise ValueError("scanner output exceeded limit")
                doc = json.loads(raw)
                if not isinstance(doc,dict) or not isinstance(doc.get("findings"),list):
                    raise ValueError("unexpected scanner JSON")
                sev = str(doc.get("max_severity","")).upper()
                if sev not in {"SAFE","NONE","INFO","LOW","MEDIUM","HIGH","CRITICAL"}:
                    raise ValueError("unknown scanner severity")
                # Respect finding severities even if a reported max is inconsistent.
                levels={str(f.get("severity","")).upper() for f in doc["findings"] if isinstance(f,dict)}
                if levels - {"SAFE","NONE","INFO","LOW","MEDIUM","HIGH","CRITICAL"}:
                    raise ValueError("unknown finding severity")
                high = sev in {"HIGH","CRITICAL"} or bool(levels & {"HIGH","CRITICAL"})
                review = sev in {"MEDIUM","LOW","INFO"} or bool(doc["findings"])
                outputs.append({"skill":p,"severity":sev,"finding_count":len(doc["findings"]),
                                "block":high,"review":review})
        state = "BLOCK" if any(o["block"] for o in outputs) else "REVIEW" if any(o["review"] for o in outputs) else "CLEAR"
        return {"driver":"cisco-ai-defense/skill-scanner","state":state,"source":source,
                "reports":outputs,"reason":"Static tool output only; no guarantee of malware absence."}
    except (OSError,ValueError,TypeError,subprocess.TimeoutExpired):
        return {"driver":"cisco-ai-defense/skill-scanner","state":"UNKNOWN",
                "source":source,"reason":"Scanner unavailable, errored, timed out, or coverage/format was incomplete."}

def check_security(snap, scanner_path):
    alerts = static_signals(snap)
    driver = cisco_driver(snap, scanner_path)
    if driver["state"] == "BLOCK":
        status,reason="FAIL","Cisco scanner reported HIGH or CRITICAL: block pending human verification; not a malware verdict."
    elif alerts or driver["state"] == "REVIEW":
        status,reason="UNKNOWN","Potentially risky static signals require human review."
    elif not snap["coverage"]["complete"] or driver["state"] == "UNKNOWN":
        status,reason="UNKNOWN","Insufficient bounded scan coverage or required skill driver unavailable."
    else:
        status,reason="PASS","Scoped static screening completed without detected signals; not a malware-free certificate."
    return result(status,reason,[a["evidence"] for a in alerts],alerts=alerts,driver=driver,
                  level="bounded_static_screening")

def assess(snap, selected=CRITERIA, scanner_path=None, now=None):
    meta=snap["metadata"]
    now=now or datetime.now(timezone.utc)
    checks={}
    license_obj=meta.get("license")
    spdx=license_obj.get("spdx_id") if isinstance(license_obj,dict) else None
    if spdx in LICENSES:
        checks["open_source"]=result("PASS","GitHub reports a recognized open-source SPDX identifier; other files/dependencies may differ.",
            [evidence(snap,"(metadata)",f"license.spdx_id={spdx}")],spdx_id=spdx,level="metadata_only")
    else:
        checks["open_source"]=result("UNKNOWN","No recognized open-source license in the bounded metadata allowlist.",
            [evidence(snap,"(metadata)",f"license.spdx_id={spdx}")],spdx_id=spdx)
    if meta.get("archived") is True or meta.get("disabled") is True:
        checks["active_maintenance"]=result("FAIL","Repository is archived or disabled.",[evidence(snap,"(metadata)","archived/disabled flag")])
    else:
        try:
            pushed=datetime.fromisoformat(meta["pushed_at"].replace("Z","+00:00"))
            days=(now-pushed).total_seconds()/86400
            if days<0:
                raise ValueError("future timestamp")
            checks["active_maintenance"]=result("PASS" if days<=MAINTENANCE_DAYS else "FAIL",
                f"Last push is {int(days)} days old; threshold {MAINTENANCE_DAYS} days. Activity proxy, not maintainer quality.",
                [evidence(snap,"(metadata)","pushed_at="+meta["pushed_at"])],threshold_days=MAINTENANCE_DAYS)
        except (ValueError,TypeError,KeyError,AttributeError):
            checks["active_maintenance"]=result("UNKNOWN","No valid push timestamp.")
    checks["local_execution"]=documentary(snap,r"\b(?:run locally|runs locally|self-hosted|self-hosting|self-hostable)\b",
                                         r"\b(?:cloud-only|cannot run locally)\b","local/self-hosted execution")
    checks["macos_arm64"]=documentary(snap,r"\b(?:supports? (?:macOS (?:ARM64|Apple Silicon)|Apple Silicon)|(?:macOS|Darwin)[ -](?:arm64|aarch64)|Apple Silicon (?:support|supported))\b",
                                        r"\b(?:Apple Silicon|macOS ARM64) (?:is )?(?:not supported|unsupported)\b","macOS ARM64 support")
    checks["no_mandatory_api_keys"]=documentary(snap,r"\b(?:no API keys? (?:are |is )?(?:required|needed)|without (?:an? )?API keys?)\b",
                                                r"\b(?:(?<!no )API keys? (?:are |is )?required|requires? (?:an? )?API keys?)\b","no mandatory API key")
    checks["no_mandatory_cloud"]=documentary(snap,r"\b(?:fully offline|works offline|runs offline|no cloud (?:services? )?required)\b",
                                             r"\b(?:cloud-only|requires? (?:a )?cloud account)\b","no mandatory cloud")
    # Open source and free tiers never establish actual total operational cost.
    payment=matches(snap,r"\b(?:paid subscription required|requires? (?:a )?paid (?:subscription|API|plan)|billing (?:is )?required)\b",True)
    checks["zero_additional_cost"]=result("FAIL" if payment else "UNKNOWN",
        "Documentation indicates a paid prerequisite." if payment else "Zero operating cost needs workload, provider terms and deployment evidence; not inferred from source license.",payment)
    checks["security_screening"]=check_security(snap,scanner_path)
    selected=tuple(dict.fromkeys((*selected,"security_screening")))
    final={c:checks[c] for c in selected}
    statuses={r["status"] for r in final.values()}
    gate="BLOCKED" if "FAIL" in statuses else "NEEDS_EVIDENCE" if "UNKNOWN" in statuses else "ELIGIBLE_FOR_DOCUMENTARY_REVIEW"
    return {"version":VERSION,"repository":snap["repository"],"commit":snap["commit"],"tree":snap["tree"],
            "evaluated_at":now.isoformat(),"decision":gate,"requirements":final,"coverage":snap["coverage"],
            "execution_authorized":False,
            "limitations":["Read-only static snapshot; not a runtime test or security certification.",
                           "Documentation matches are heuristic and may need contextual verification.",
                           "No repository code, hooks, installers, dependencies, or workflows are executed."]}

def evaluate(repo, criteria=CRITERIA, token=None, scanner_path=None, api=None):
    repo=parse_repo(repo)
    selected=parse_criteria(",".join(criteria))
    return assess(snapshot(repo,api or GitHub(token)),selected,scanner_path)

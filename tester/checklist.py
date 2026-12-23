"""Owner-reviewed controls that cannot be verified from a web response."""

STATUSES = {
    "unreviewed": "Unreviewed",
    "needs_work": "Needs work",
    "reviewed": "Reviewed",
    "not_applicable": "Not applicable",
}

CONTROLS = {
    "admin_access": {
        "area": "Identity",
        "title": "Administrator access",
        "question": "Are administrative accounts protected by MFA and limited to people who still need access?",
        "evidence": "Review the current role assignments, exceptions and offboarding process. Record the access review date and a reference to the decision.",
    },
    "sessions": {
        "area": "Identity",
        "title": "Session lifecycle",
        "question": "Do sessions expire, renew after sign-in or privilege changes, and end on logout?",
        "evidence": "Check the session configuration and automated sign-in, timeout and logout tests. Keep actual session identifiers out of the note.",
    },
    "permissions": {
        "area": "Identity",
        "title": "Authorization boundaries",
        "question": "Does the server enforce the intended permissions for each role and account?",
        "evidence": "Compare the approved role matrix with server-side authorization tests, including separation between customer accounts. Record exceptions and their owner.",
    },
    "secrets": {
        "area": "Operations",
        "title": "Credentials and key rotation",
        "question": "Are production secrets kept out of releases and logs, with an owner and a tested rotation process?",
        "evidence": "Review secret storage permissions and the latest rotation record. Reference a ticket or date without copying a key, password or token.",
    },
    "releases": {
        "area": "Operations",
        "title": "Dependencies and releases",
        "question": "Is there a known inventory of deployed components and a process for updating them?",
        "evidence": "Review the release manifest, dependency lockfiles or software bill of materials, and the most recent patch decision. Confirm who maintains third-party scripts.",
    },
    "renewal": {
        "area": "Operations",
        "title": "Certificate renewal",
        "question": "Are renewals monitored for every production hostname, including CDN and proxy endpoints?",
        "evidence": "Confirm renewal ownership, expiry alerts and the last deployment record. A valid certificate seen today cannot confirm that the next renewal will work.",
    },
    "retention": {
        "area": "Privacy",
        "title": "Data retention and deletion",
        "question": "Are retention periods and deletion responsibilities defined for personal data, exports, logs and backups?",
        "evidence": "Review the data inventory and evidence that the retention schedule runs. Include exported assessment files and document approved exceptions.",
    },
    "logging": {
        "area": "Privacy",
        "title": "Logging and alert review",
        "question": "Are sensitive fields removed before logging, and does someone review important alerts?",
        "evidence": "Check a sanitized log sample and alert routing record. Confirm access restrictions and how false positives are handled.",
    },
    "restore": {
        "area": "Recovery",
        "title": "Backup restoration",
        "question": "Can the team restore the website and its data within the agreed recovery window?",
        "evidence": "Check the last isolated restore exercise, integrity checks, elapsed time and outstanding follow-up work. A successful backup job alone is insufficient.",
    },
    "response": {
        "area": "Recovery",
        "title": "Incident response",
        "question": "Does the team know who coordinates containment, recovery and notifications after a reported incident?",
        "evidence": "Review escalation ownership and the last exercise or incident follow-up. Reference the response plan without pasting personal contact details.",
    },
}


def checklist_rows(saved):
    rows = []
    for key, control in CONTROLS.items():
        record = saved.get(key, {})
        rows.append({"id": key, **control, "status": record.get("status", "unreviewed"),
                     "note": record.get("note", ""), "updated_at": record.get("updated_at"),
                     "revision": record.get("revision", 0)})
    return rows

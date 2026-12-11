# Terraform security review -- plan-JSON attack-path analyzer (offline)
# SCOPE: LAB-ONLY / EDUCATIONAL. Runs against a fixture shaped like a real
#        `terraform show -json tfplan.bin` export, or against your own plan
#        JSON passed as argv[1]. Touches no cloud APIs, applies nothing.
# WHAT IT PROVES:
#   1. The plan JSON, not the HCL diff, is the review artifact: the fixture's
#      resource_changes array carries a wildcard trust principal and an
#      unscoped iam:PassRole that a rule-by-rule HCL read misses, because
#      the trust is computed inside a module.
#   2. Credential-bearing attributes ride in plan/state regardless of
#      `sensitive = true` -- the scanner greps raw JSON for password/secret
#      patterns that sensitive-marking never redacts.
#   3. Retention arithmetic turns a CI artifact policy into a standing
#      credential store: runs_per_week * retention_days / 7 plans exist at
#      any moment, each a candidate credential snapshot.
# EXPECTED OUTPUT (verified by running this script on the fixture):
#   PLAN: 5 resource changes reviewed
#     [CRIT] aws_iam_role.app_runner: wildcard trust principal in assume policy
#     [CRIT] aws_iam_role_policy_attachment.admin: AdministratorAccess attach
#     [HIGH] aws_iam_role_policy.unscoped_pass: iam:PassRole granted without resource scope
#   SECRETS: 2 credential-bearing attributes in raw JSON (sensitive flag ignored)
#   RETENTION: 20 runs/week * 90 days -> ~257 plan artifacts standing
#   VERDICT: 3 policy denies -- do not gate this plan on a scanner pass
#
# Usage: python terraform-security-review-poc.py            (fixture demo)
#        python terraform-security-review-poc.py tfplan.json (your own plan)

import json
import re
import sys

# Fixture shaped like `terraform show -json`: the two fields reviewers
# actually need are resource_changes[].type / .address / .after (the
# post-apply attribute values, computed values included).
TRUST_WILDCARD = ('{"Version":"2012-10-17","Statement":[{"Effect":"Allow",'
                  '"Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}')
POLICY_UNSCOPED = ('{"Version":"2012-10-17","Statement":['
                   '{"Effect":"Allow","Action":["iam:PassRole","s3:ListBucket"],'
                   '"Resource":"*"},'
                   '{"Effect":"Allow","Action":"rds:ModifyDBInstance",'
                   '"Resource":"arn:aws:rds:eu-west-1:111122223333:db:pgcrypto-prod"}]}')
FIXTURE = {
    "format_version": "1.2",
    "resource_changes": [
        {"address": "aws_iam_role.app_runner", "type": "aws_iam_role",
         "after": {"name": "app-runner", "assume_role_policy": TRUST_WILDCARD}},
        {"address": "aws_iam_role_policy_attachment.admin",
         "type": "aws_iam_role_policy_attachment",
         "after": {"role": "app-runner",
                   "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}},
        {"address": "aws_iam_role_policy.unscoped_pass",
         "type": "aws_iam_role_policy",
         "after": {"role": "app-runner", "policy": POLICY_UNSCOPED}},
        {"address": "aws_db_instance.pgcrypto_prod", "type": "aws_db_instance",
         "after": {"identifier": "pgcrypto-prod",
                   "master_user_secret": "tf-2026-Rds!M4ster-x91",
                   "engine": "postgres"}},
        {"address": "aws_iam_access_key.ci_automation", "type": "aws_iam_access_key",
         "after": {"user": "ci-automation",
                   "secret": "AKIA-example-never-rotate-key-4421"}},
    ],
    "configuration": {"provisioners": []},
}

# Secret-shaped attribute names that appear verbatim in plan JSON even when
# the CLI output was redacted with sensitive = true.
SECRET_HINTS = re.compile(
    r'"[a-z0-9_]*(password|secret|private_key|token)[a-z0-9_]*"\s*:\s*"[^"]{8,}"',
    re.IGNORECASE)

ADMIN_POLICIES = ("AdministratorAccess", "PowerUserAccess", "*")

def review_changes(changes):
    findings = []
    for ch in changes:
        after = ch.get("after") or {}
        addr = ch["address"]
        trust = after.get("assume_role_policy", "")
        if '"AWS":"*"' in trust or '"AWS": "*"' in trust or '"Principal":"*"' in trust:
            # wildcard trust = anyone in the world can mint this identity;
            # no external_id condition present either, so no confused-deputy brake
            findings.append(("CRIT", addr, "wildcard trust principal in assume policy"))
        if ch["type"] == "aws_iam_role_policy_attachment":
            arn = after.get("policy_arn", "")
            if any(p in arn for p in ADMIN_POLICIES):
                findings.append(("CRIT", addr, "AdministratorAccess attach"))
        if ch["type"] in ("aws_iam_role_policy", "aws_iam_policy"):
            pol = after.get("policy", "")
            # PassRole without a role-scoped Resource is the confused-deputy
            # enabler: the holder can hand ANY role to compute it controls
            if '"iam:PassRole"' in pol and ('"Resource":"*"' in pol or '"Resource": "*"' in pol):
                findings.append(("HIGH", addr, "iam:PassRole granted without resource scope"))
    return findings

def grep_secrets(raw):
    return SECRET_HINTS.findall(raw) and SECRET_HINTS.finditer(raw)

def retention(runs_per_week, days):
    # plan artifacts standing at any moment under a retention policy
    return int(runs_per_week * days / 7)

def main(plan_path=None):
    doc = FIXTURE if plan_path is None else json.load(open(plan_path))
    changes = doc.get("resource_changes", [])
    print("PLAN: %d resource changes reviewed" % len(changes))
    findings = review_changes(changes)
    for sev, addr, msg in findings:
        print("  [%s] %s: %s" % (sev, addr, msg))
    raw = json.dumps(doc)
    hits = list(SECRET_HINTS.finditer(raw))
    print("SECRETS: %d credential-bearing attributes in raw JSON (sensitive flag ignored)"
          % len(hits))
    for h in hits[:3]:
        print("  attr: %s" % h.group(1))
    print("RETENTION: %d runs/week * %d days -> ~%d plan artifacts standing"
          % (20, 90, retention(20, 90)))
    crit = sum(1 for f in findings if f[0] == "CRIT")
    print("VERDICT: %d policy denies -- %s"
          % (len(findings),
             "do not gate this plan on a scanner pass" if crit else "review findings manually"))

def selftest():
    import io, contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        main()
    out = buf.getvalue()
    assert "wildcard trust principal" in out
    assert "AdministratorAccess" in out
    assert "SECRETS: 2" in out, "secret grep count wrong"
    assert "~257 plan artifacts" in out
    print("selftest OK")

if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    else:
        main(sys.argv[1] if len(sys.argv) > 1 else None)

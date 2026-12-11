# Terraform security review: reviewing the plan is pre-mortem attack-path analysis

A three-year-old plan file broke the cleanest Terraform estate I ever audited. Reviewed modules, policy-as-code gates, least-privilege design I could barely fault -- and initial access came from that plan file sitting in a CI artifact store. After a decade of breaking into cloud environments, I can say this plainly: the majority of critical exposure I find was shipped through IaC with a clean pull request, an approving reviewer, and a pipeline that did exactly what it was told. My thesis: infrastructure-as-code moved the vulnerability from the runtime, where it was at least observable, into the version control system, where it is invisible until exploited. Security review of Terraform is therefore not a code-quality exercise; it is pre-mortem attack-path analysis, and most of the tooling sold for it measures the wrong thing.

The organizing idea here is state gravity. Everything with read access to infrastructure truth -- the state file, the plan artifacts, the CI identity, the backend bucket -- accretes credentials and pulls other secrets toward it, and the pull strengthens with every apply. A state file starts holding one RDS password and ends, three years later, holding the connection strings of every database, the keys of every IAM user, and the topology of every network. Gravity explains the review ordering: you rank IaC exposure not by the code's quality but by how deep in the gravity well the artifact sits. The state bucket is the singularity; the plan file is a chunk that escaped orbit.

## Static scanners find footguns, not attack paths

tfsec (now folded into Trivy) and Checkov will happily flag public S3 buckets, open security groups, and unencrypted volumes, and they are worth having in CI because they are free signal. But they operate rule-by-rule on isolated resources, and real exposure is compositional. Why did no tool flag the bucket that was private, fronted by a CloudFront distribution whose origin access identity grants `s3:GetObject` to a role assumable by a lambda with a public function URL? The deeper issue is that scanner findings measure configuration hygiene while attackers measure reachability. Use the scanners to kill the boring findings so human review time goes to tracing how permissions and network paths compose across resources in the plan. The review artifact that matters is the plan JSON, not the diff:

```
    terraform plan -out=tfplan.bin
    terraform show -json tfplan.bin > tfplan.json
    conftest test tfplan.json --policy policies/no-wildcard-trust.rego
```

Conftest evaluates Rego against the `resource_changes` array, which means policy sees what will exist, not what was typed.

## The state file is the real production database

tfstate contains every resource attribute, including database passwords written into connection strings, `secret` outputs for IAM users, and the full topology of the environment. A state file in a public bucket, an unencrypted S3 backend, or a CI artifact retention policy that keeps plan files (which embed the same values) is a credential breach with a version history. The standard mitigations are known and routinely skipped: S3 backend with SSE and versioning plus DynamoDB locking, secrets in Secrets Manager or Vault referenced by data source rather than literal, and `sensitive = true` -- which, note carefully, redacts CLI output but does NOT redact the state file. Everyone with read access to the backend has read access to the environment's credentials. In red-team terms, the state bucket is tier zero, and almost nobody treats it that way. On engagements, one of my first bucket requests is whatever the Terraform backend is; when it works with `--no-sign-request`, the assessment is half over.

## The operator's decision path

Fork one: review the HCL or the plan JSON first. The tempting option is the HCL diff, because it is what the PR shows and what reviewers are trained on. Wrong turn -- HCL describes intent, and intent hides composition. The plan JSON's `resource_changes` array shows what will actually exist after apply, including values computed from data sources and module internals. Two configs that look identical in HCL can produce materially different trusts in the plan. Plan-first, HCL-second, every time.

Fork two, on obtaining read access to the state backend during an engagement: enumerate everything or sample deliberately. The tempting option is pulling every credential and validating each one, because each validation is a crisp proof. Wrong twice: validating state-derived credentials fires authentication events in the target's logs under a session tied to a leaked artifact (an alert-worthy pairing), and a full sweep takes your evidence handling into hundreds of secrets that must now be inventoried and accounted for in the debrief. The right move: identify the two or three tier-zero credentials (the apply role, a master database password), validate only what proves the finding, and treat the rest as an inventory line.

Fork three, on finding drift between git and cloud: report the gap or exploit through it. The tempting option is exploiting through the console-granted hole, because it is unreviewed by definition. But drift-cut paths are the client's *known-unknowns* -- they often already suspect them, and the demonstration adds little. The higher-value path is the reverse direction: what the *pipeline* would do to the drifted resource on the next apply. A `terraform apply` that reverts an emergency security-group rule mid-incident is an availability finding no one has modeled, and it lands harder in the debrief.

## The arithmetic of state and artifacts

Some concrete numbers put the state problem in proportion. A mid-size estate's state file: 200 resources averaging 4 KB of JSON attributes is roughly 800 KB per environment -- small enough to exfiltrate in one request, rich enough to hold a few hundred credential-bearing attributes. Plan files carry the same values for resources *about to exist*, so a retained plan is a credential snapshot with a date on it. Retention is the multiplier: a CI default of 90 days across 20 plan runs per week holds, at any moment, roughly 257 plan artifacts -- each a candidate credential store. IAM keys generated by Terraform are the dangerous subset: a generated RDS password may rotate on the next apply, but an `aws_iam_access_key` resource's secret persists until the resource is replaced, so a three-year-old plan's IAM key can still be live (and I have confirmed exactly that more than once). Enumeration cost for the attacker: one `aws s3 sync` of the backend bucket -- minutes, unlogged unless data events are on.

## IAM in Terraform is where reviews go to die

The resource definitions are verbose, so reviewers approve them on pattern recognition, and pattern recognition is exactly what a confused deputy needs. The recurring shape: an IAM role whose trust policy admits an account root or a wildcard principal without an external ID condition; an `aws_iam_role_policy_attachment` adding AdministratorAccess "temporarily" in a commit that is now four years old; `iam:PassRole` granted without resource scoping, so a workload can hand any role in the account to compute it controls. Each is individually reviewable; none gets reviewed, because the diff is 300 lines of HCL. The fix is structural, not vigilance:

```
    package terraform.iam
    deny[msg] {
      change := input.resource_changes[_]
      change.type == "aws_iam_role"
      trust := change.after.assume_role_policy
      contains(trust, "\"AWS\": \"*\"")
      msg := sprintf("%s: wildcard trust principal", [change.address])
    }
```

OPA policies evaluated against plan JSON that reject wildcard trust principals, AdministratorAccess attachments, and unscoped PassRole as hard failures. Policy-as-code does not get tired on line 300. The reviewer's attention is the scarcest security resource in the pipeline, and every scanner rule moves another class of bug out of that budget.

## Plan files are artifacts with credentials inside

Teams obsess over state files and then email plan files around. A `terraform plan` output, and the binary plan file produced by `terraform plan -out`, embeds computed attribute values, including generated secrets, connection strings, and key material for resources not yet created. CI systems that upload plan artifacts for PR commenting, or that retain logs of plan output, are persisting credentials outside the state backend's access controls. Treat plan artifacts with the same tier-zero handling as state, and prefer commenting a structural summary (resource addresses and changed attributes, values redacted). The tooling-default angle is what bites: artifact retention is usually configured by the platform team and forgotten, so the plan files from three years ago sit in CI storage with credentials that may still be valid.

## The plan/apply gap is where drift becomes privilege

Terraform's authority lasts exactly until someone makes a console change that `terraform apply` does not revert -- and the inverse: a console-granted permission (a security group rule opened during an incident, a bucket policy loosened by a data engineer) can persist indefinitely because no pipeline run touches it. Drift detection via `terraform plan -refresh-only` on a schedule is a security control disguised as an operations chore. Every environment has two configurations -- the one in git and the one in the cloud -- so which one does the attacker need? Only the gap between them. I always enumerate that gap first, because console changes made under pressure are unreviewed by definition, and pressure recurs.

## Pipeline identity is the least-audited tier-zero principal

The CI role that runs `terraform apply` can create anything the code can define, which makes the OIDC trust configuration of that pipeline a crown-jewel trust policy. The failures I exploit: branch-based conditions on `token.actions.githubusercontent.com` matched with prefix wildcards instead of exact repo and ref substrings, `pull_request_target` workflows checking out untrusted code with pipeline secrets present, and long-lived CI credentials in environment variables. A federated trust policy that trusts `repo:org/*` hands every fork-capable workflow a path to your apply role. The correct shape is exact:

```
    "Condition": {
      "StringEquals": {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub":
          "repo:acme/infra:ref:refs/heads/main"
      }
    }
```

Plus environment protection rules on the deploy environment, and a threat model that treats source-control compromise as infrastructure compromise, because with this architecture it is -- no additional exploit required. The pipeline's trust policy is the real security boundary.

## Defender telemetry: watching the IaC path itself

| Signal | Telemetry source / field | Meaning | Noise |
|---|---|---|---|
| AssumeRole of the apply role outside pipeline window | CloudTrail, principal != CI OIDC session | pipeline identity abused | near zero |
| GetObject on state bucket from new principals | CloudTrail data events on backend bucket | state theft in progress | low |
| SetIamPolicy / PutRolePolicy with wildcard trust | CloudTrail management events | confused deputy being shipped | low |
| Unexplained drift on IAM or SG resources | refresh-only plan diff | out-of-band change under pressure | medium |
| OIDC sub with wildcard/prefix in trust policy | config review of role trust | fork-reachable apply role | near zero |

## Failure modes of the review

The review itself misleads in specific ways. Scanner-clean does not mean path-clean: the wrong recovery is signing off a plan because conftest returned zero denies; the right one is tracing reachability across resources, since the Rego rules only encode the classes you thought of. The state read that returns 403 for one prefix but 200 for another means backend bucket policies are split per-prefix (workspaces as prefixes) -- wrong recovery: reporting the backend as protected; right recovery: enumerating every workspace prefix, because the forgotten `legacy-env` workspace is the one holding the 2021 keys. Plan JSON parsing that silently drops nested blocks can hide a wildcard trust from your Rego -- verify by grepping the raw JSON as well as running the policy. And the drift check that returns "no changes" can mean no drift *or* no refresh permission -- confirm the provider actually read state from the cloud, or your clean drift report is an artifact of an API error you never surfaced.

The engagement behind my opening deserves its detail back: the client's plan files were retained by a default CI policy nobody had reviewed, and one of them contained a generated RDS master password that had never been rotated because the resource had never been replaced. Their defense assumed the artifact was a build product. It was a credential store with a build name. The controls they invested in were all correct and pointed one layer away from the credential.

Terraform does not make infrastructure safer -- it makes infrastructure reproducible, and reproducibility is security-neutral: it will reproduce your least-privilege design or your confused deputy with equal fidelity. Review the plan like an attacker reading a network diagram, protect the state like a credential store, and gate the pipeline like the tier-zero principal it is.

## The Dialectic

Objection one: "OIDC federation replaced long-lived CI keys -- the pipeline problem is solved." Federation moved the credential from a static secret to a minted token, and in doing so moved the attack from key theft to trust-policy logic. The failures are now in the `sub` condition string, the environment protection rules, and the workflow's `permissions:` block -- all reviewed less often than the old static key was rotated. Objection two: "Policy-as-code gates catch this class." They catch the classes you encoded, which is the wrong recovery from the failure section: a conftest pass is evidence about your rule library, not about the plan. Objection three, the platform team's: "Developers would never tolerate tier-zero handling of artifacts." They tolerate it exactly as long as the handling is automatic -- backend encryption, retention limits, artifact scrubbing -- and never when it depends on remembering. The whole discipline reduces to one design question: which artifacts does your platform make dangerous by default?

## The End-to-End Trace

How the opening breach actually unfolded, reconstructed from logs. Week minus three: a support engineer runs `terraform plan -out=tfplan.bin` locally against the legacy workspace; the CI artifact uploader, hungry for debugging context, archives the plan alongside the run. Week zero: I find the artifact store through an over-permissive IAM role in an unrelated engagement branch; listing shows 240 plan files, oldest three years. Week zero plus one hour: the legacy-env plan parses cleanly; the RDS master password sits in an output block, `sensitive = true` in the state but plaintext in the artifact. Week zero plus two hours: the IAM key from the same plan still validates -- the resource had never been replaced, so the credential never rotated. Week zero plus three hours: the apply role is reachable through the same store via OIDC runners trusting a wildcard repo pattern. Total elapsed attack time, from artifact listing to apply role: an afternoon. Total time the client had spent thinking about plan files before the engagement: zero minutes -- they had a full KMS inventory, a polished PR process, and a questionnaire that asked about S3 encryption and never about retention.

## The Actor-Tier Analysis

Who touches the IaC path, and what each tier actually takes.

| Actor tier | IaC entry point | Prize | What stops them |
|---|---|---|---|
| opportunistic scanner | public repo misconfig, exposed backend | one working credential | backend access controls, data-event logging |
| organized intrusion actor | CI artifact stores, plan retention | tier-zero apply identity | retention limits, tier-zero handling |
| rival / supply-chain actor | module registries, PR injection | persistent pipeline control | exact OIDC sub, protected environments |
| malicious insider | drift gap, console under pressure | unreviewed standing access | refresh-only diff telemetry |

The tier reading that lands with platform teams: everyone models the scanner tier because it is the one their scanners report, but the organized tier never touches the repository -- it goes straight to artifact stores, where credentials live without the review culture. The supply-chain tier is the one the OIDC era created: a fork-reachable apply role converts any contributor into a pipeline identity, which is why the exact `sub` match is the boundary itself. Prioritization follows the prizes: retention limits first, exact trust policy second, drift telemetry third.

## The Detection Rule

The rule that catches the IaC path mid-breach, in CloudTrail terms. Condition: an AssumeRole of the apply role whose session source differs from the CI OIDC identity -- session issuer not the pipeline's provider, or source identity absent. Threshold: any occurrence alerts critical on production estates; the pipeline has exactly one legitimate session shape, so the baseline is trivial. Pairs with data-event logging on the backend bucket (GetObject from principals outside the CI role and the platform team's list) and a management-event rule on PutRolePolicy/SetIamPolicy where the embedded policy document contains a wildcard principal. Known false positives: break-glass access during incidents (suppress via the change ticket, then review the ticket), and tooling that assumes roles for read-only drift checks -- give those their own role rather than widening the rule. Tuning point: source-identity tags on the CI role turn the noisy "different principal" question into a clean "missing tag" question, and missing-tag alerts are near-zero-noise.

## Hunt-Next

Where the IaC review discipline goes next, in yield order. First: OpenTofu and multi-backend estates -- the tooling split means some workspaces ride the S3 backend and others ride newer backends with different access models, and nobody has a single inventory of which state holds what. Second: Crossplane, Pulumi, and CDKTF estates, where the "state" is spread across Kubernetes etcd and the CI identity model differs; the gravity model transfers, the artifact names do not, and reviewers keep missing them. Third: module registry poisoning -- private registries with write access held too broadly, and `source` URLs pinned to tags that can be re-pointed. Fourth: plan/apply separation maturity: estates where the plan identity and the apply identity are the same role, which collapses the review gate into one credential. Fifth: AI-assisted IaC review tooling entering pipelines with read access to state and plan artifacts. The reproducibility keeps getting better; the question is whether anyone audits what it reproduces.

## Proof of concept

`v5-poc/terraform-security-review-poc.py` runs the review the way I run it: plan JSON in, attack-path findings out. It flags wildcard trust principals, AdministratorAccess attachments, and unscoped `iam:PassRole` in the `resource_changes` array, greps raw JSON for credential-shaped attributes that `sensitive = true` never redacts, and computes the standing artifact count from the retention policy:
```python
def review_changes(changes):
    findings = []
    for ch in changes:
        after = ch.get("after") or {}
        trust = after.get("assume_role_policy", "")
        # wildcard trust = anyone can mint this identity; no external_id brake
        if '"AWS":"*"' in trust or '"AWS": "*"' in trust:
            findings.append(("CRIT", ch["address"],
                             "wildcard trust principal in assume policy"))
        pol = after.get("policy", "")
        if '"iam:PassRole"' in pol and '"Resource":"*"' in pol:
            findings.append(("HIGH", ch["address"],
                             "iam:PassRole granted without resource scope"))
    return findings
```

On the embedded fixture (5 resource changes) it prints two CRIT findings, the PassRole HIGH, two credential-bearing attributes found despite sensitive marking, and the retention math (20 runs/week x 90 days = about 257 plans standing).

## The lab

`v5-lab/terraform-security-review-lab.yml` needs no cloud for the analyzer -- run the selftest, then point the script at a real plan JSON from your own estate. An optional LocalStack service lets you generate a bad plan (wildcard-trust IAM role) fully offline.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

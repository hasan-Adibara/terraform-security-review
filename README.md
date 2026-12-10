# Terraform security review: reviewing the plan is pre-mortem attack-path analysis

A Terraform plan review that only reads the diff is reviewing the code, not the consequences -- and the consequences are what an attacker inherits. After a decade of breaking into cloud environments, I can tell you that the majority of critical exposure I find was shipped through IaC with a clean pull request, an approving reviewer, and a pipeline that did exactly what it was told. My thesis: infrastructure-as-code moved the vulnerability from the runtime, where it was at least observable, into the version control system, where it is now invisible until exploited. Security review of Terraform is therefore not a code-quality exercise; it is pre-mortem attack-path analysis, and most of the tooling sold for it measures the wrong thing.

## Static scanners find footguns, not attack paths

tfsec (now folded into Trivy) and Checkov will happily flag public S3 buckets, open security groups, and unencrypted volumes, and they are worth having in CI because they are free signal. But they operate rule-by-rule on isolated resources, and real exposure is compositional: an S3 bucket that is private, fronted by a CloudFront distribution whose origin access identity grants `s3:GetObject` to a role assumable by a lambda with a public function URL, is flagged as nothing by every scanner I have run. The second-order meaning is that scanner findings measure configuration hygiene while attackers measure reachability. Use the scanners to kill the boring findings so human review time is spent on the one thing they cannot do -- tracing how permissions and network paths compose across resources in the plan. The review artifact that matters is the plan JSON, not the diff:

```
    terraform plan -out=tfplan.bin
    terraform show -json tfplan.bin > tfplan.json
    conftest test tfplan.json --policy policies/no-wildcard-trust.rego
```

Conftest evaluates Rego against the `resource_changes` array, which means policy can see what will exist, not what was typed.

## The state file is the real production database

tfstate contains every resource attribute, including database passwords written into connection strings, `secret` outputs for IAM users, and the full topology of the environment. A state file in a public bucket, an unencrypted S3 backend, or a CI artifact retention policy that keeps plan files (which embed the same values) is a credential breach with a version history. The standard mitigations are known and routinely skipped: S3 backend with SSE and versioning plus DynamoDB locking, secrets in Secrets Manager or Vault referenced by data source rather than literal, and `sensitive = true` -- which, note carefully, redacts CLI output but does NOT redact the state file. Second-order meaning: your threat model for Terraform must include everyone with read access to the backend, because read access to state is read access to the environment's credentials. In red-team terms, the state bucket is tier zero, and almost nobody treats it that way. On engagements, one of my first bucket requests is whatever the Terraform backend is; when it works with `--no-sign-request`, the assessment is half over.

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

OPA policies evaluated against plan JSON that reject wildcard trust principals, AdministratorAccess attachments, and unscoped PassRole as hard failures. Policy-as-code does not get tired on line 300. Second-order meaning: the reviewer's attention is the scarcest security resource in the pipeline, and every scanner rule moves another class of bug out of that budget.

## Plan files are artifacts with credentials inside

Teams obsess over state files and then email plan files around. A `terraform plan` output, and the binary plan file produced by `terraform plan -out`, embeds computed attribute values, including generated secrets, connection strings, and key material for resources not yet created. CI systems that upload plan artifacts for PR commenting, or that retain logs of plan output, are persisting credentials outside the state backend's access controls. Treat plan artifacts with the same tier-zero handling as state, and prefer commenting a structural summary (resource addresses and changed attributes, values redacted) wherever human eyes only need the diff shape. The second-order point is about tooling defaults: artifact retention is usually configured by the platform team and forgotten, so the plan files from three years ago sit in CI storage with credentials that may still be valid -- generated database passwords rotate with the next apply, but generated IAM keys frequently do not.

## The plan/apply gap is where drift becomes privilege

Terraform's authority lasts exactly until someone makes a console change that `terraform apply` does not revert -- and the inverse: a console-granted permission (a security group rule opened during an incident, a bucket policy loosened by a data engineer) can persist indefinitely because no pipeline run touches it. Drift detection via `terraform plan -refresh-only` on a schedule is a security control disguised as an operations chore. Second-order meaning: every environment has two configurations -- the one in git and the one in the cloud -- and the attacker only needs the gap between them. I always enumerate that gap first on an engagement, because console changes made under pressure are unreviewed by definition, and pressure recurs.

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

Plus environment protection rules on the deploy environment, and a threat model that treats source-control compromise as infrastructure compromise, because with this architecture it is -- no additional exploit required. Second-order meaning: in IaC estates the version control system inherits the blast radius of the cloud, so the pipeline's trust policy is the real security boundary, and it is edited by whoever merges most often.

## Defender telemetry: watching the IaC path itself

| Signal | Telemetry source / field | Meaning | Noise |
|---|---|---|---|
| AssumeRole of the apply role outside pipeline window | CloudTrail, principal != CI OIDC session | pipeline identity abused | near zero |
| GetObject on state bucket from new principals | CloudTrail data events on backend bucket | state theft in progress | low |
| SetIamPolicy / PutRolePolicy with wildcard trust | CloudTrail management events | confused deputy being shipped | low |
| Unexplained drift on IAM or SG resources | refresh-only plan diff | out-of-band change under pressure | medium |
| OIDC sub with wildcard/prefix in trust policy | config review of role trust | fork-reachable apply role | near zero |

A field note that motivates the whole discipline: on one engagement the client's Terraform was immaculate -- reviewed modules, policy-as-code gates, least-privilege modules I could barely fault. Initial access came from a three-year-old plan file retained in their CI artifact store, which contained a generated RDS master password that had never been rotated because the resource had never been replaced. Their defense assumed the artifact was a build product. It was a credential store with a build name. The controls they invested in were all correct and all pointed one layer away from where the credential actually lived.

## What I would put my name on

Terraform does not make infrastructure safer -- it makes infrastructure reproducible, and reproducibility is security-neutral: it will reproduce your least-privilege design or your confused deputy with equal fidelity. Review the plan like an attacker reading a network diagram, protect the state like a credential store, and gate the pipeline like the tier-zero principal it is -- because that is what it is.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

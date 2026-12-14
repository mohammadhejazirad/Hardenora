# Configuration

Policy files are YAML, schema version 1, at most 64 KiB. Unknown fields and
duplicate keys are rejected. A policy cannot name a shell command.

```yaml
schema_version: 1
profile: balanced
roles:
  - general
connectivity: offline
```

Profiles: `basic`, `balanced`, `strict`, `custom`.
Roles: `general`, `web`, `laravel`, `database`, `container-host`,
`reverse-proxy`, `mail`, `dns`, `vpn-gateway`.

`basic` and `strict` never auto-apply. `balanced` may persist the allowlisted
sysctls when the platform apply policy is `experimental_low_risk`. `custom`
may do that only for rule IDs listed under `remediate`, and only if the
executor still classifies the action as the low-risk sysctl handler.

Exceptions need `rule_id`, `reason`, `owner`, and a future `expires`. An
exception changes Fail, Warning, or Manual Review to Excepted. It never
becomes Pass.

Examples: `policies/profiles/`.

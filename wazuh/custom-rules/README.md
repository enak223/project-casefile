# Custom Wazuh Rules

Casefile doesn't define its own Wazuh rules. It triages alerts from stock Wazuh rules and from the rule library in [Project Tripwire](https://github.com/enak223/project-tripwire).

| Rule | Source | Technique |
|---|---|---|
| 5763, 5712 | Stock Wazuh (sshd brute force) | T1110 |
| 101002 | [Tripwire: T1136.001 local account](https://github.com/enak223/project-tripwire/blob/main/rules/persistence/T1136.001-local-account/wazuh_rule.xml) | T1136.001 |

To add a rule to the pipeline, add its ID to the `<rule_id>` list in the n8n integration block of `ossec.conf`. A rule that fires in Wazuh but isn't on that list never reaches triage.

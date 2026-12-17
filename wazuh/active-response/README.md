# Active Response

How Project Casefile executes containment on an endpoint after an analyst approves it
in the n8n pipeline. Both commands are triggered through the Wazuh API
(`PUT /active-response?agents_list=<id>`) from the workflow's response branch, never
autonomously.

## Commands

| Command | Action | Script | Trigger |
|---|---|---|---|
| `firewall-drop` | Add the attacker source IP to the iptables deny list | built-in agent script | Analyst approval |
| `disable-account` | Lock the targeted user account (`passwd -l`) | built-in agent script | Analyst approval; **guard skips root/system** |

Both are **out-of-the-box Wazuh scripts** that ship on every Linux agent in
`/var/ossec/active-response/bin/`. There is no custom script in this repo — the manager
already defines both commands in `ossec.conf`:

```xml
<command>
  <name>disable-account</name>
  <executable>disable-account</executable>
  <timeout_allowed>yes</timeout_allowed>
</command>
```

## How disable-account is triggered

After the analyst approves, the workflow authenticates to the Wazuh API and PUTs:

```json
{
  "command": "!disable-account",
  "alert": { "data": { "dstuser": "<account>" } }
}
```

The agent's `disable-account` script reads `dstuser` from the alert and locks that
account. Confirm with `passwd -S <account>` — the status field flips from `P` (usable)
to `L` (locked).

> Linux/Unix only. Wazuh ships no built-in Windows `disable-account`; a Windows endpoint
> would need a custom `disable-account-win.cmd`. Out of scope here — the monitored host
> (`ubuntu-webserver`, agent 003) is Linux.

## Safety guard (`Account Disable Guard` node)

A compromised-account response that can lock **root** is dangerous. The `Account Disable
Guard` Code node sits between `Wazuh Auth` and `Disable Account` and emits a target only
when the account is safe to lock:

- no account named in the alert → **skip**
- `dstuser` is `root` or a system/service account (denylist) → **skip** (left for a human)
- otherwise → disable

The alert carries the account **name**, not its uid, so system accounts are screened by
name rather than `uid < 1000`.

## Wiring

```
Approved? → Wazuh Auth ─┬→ Block IP            (firewall-drop, srcip)
                        └→ Account Disable Guard → Disable Account   (disable-account, dstuser)
```

Both actions fire on the **one** approval.

## Known limitations / next steps

- **Approval is driven by `block_ip`.** The gate opens only when triage recommends an IP
  block with a valid external attacker IP; disable-account then rides on that same
  approval. An account-compromise alert with no blockable IP will not currently open the
  gate. Making `disable_account` a first-class approval trigger is a follow-up.
- **Approval email transparency.** The approval email currently names only the IP block.
  It should also state the account that will be disabled, so the approver acts with full
  knowledge. Recommended one-line addition to the email node.

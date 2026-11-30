# vspam.org integrations

[![protected by vspam.org](https://api.vspam.org/api/v1/badge/protected.svg)](https://vspam.org/)
[![Tests](https://github.com/vspam-org/integrations/actions/workflows/test.yml/badge.svg)](https://github.com/vspam-org/integrations/actions/workflows/test.yml)

Tested filter configuration for [vspam.org](https://vspam.org), a collaborative
phishing and abuse blocklist for mail operators. Querying the list is free, and
a delist request needs no account.

Every directory here has a test suite that runs against the real filter in
Docker — not a mock. If you change something, run it.

## Start here: you may not need any of this

The DNSBL path needs nothing installed and works with whatever already does
domain (RHSBL) lookups:

```conf
# Postfix, /etc/postfix/main.cf
smtpd_recipient_restrictions =
    permit_mynetworks,
    permit_sasl_authenticated,
    reject_unauth_destination,
    warn_if_reject reject_rhsbl_sender dnsbl.vspam.org
```

`reject_rhsbl_sender` asks for the domain of the envelope sender.
`warn_if_reject` in front of it means nothing is refused: Postfix logs a
`reject_warning` line for each message it would have rejected and goes on to
the next restriction. Read those lines for a week first:

```bash
grep 'reject_warning.*dnsbl.vspam.org' /var/log/mail.log
```

Postfix cannot score; it rejects or it does not. If the warnings are all mail
you would refuse, drop `warn_if_reject` and name the codes you are refusing,
for example `reject_rhsbl_sender dnsbl.vspam.org=127.0.0.[2..4]`. Without
`=...` every code is refused alike. Better, let a filter that scores do it: the
SpamAssassin and Rspamd configurations below.

**The zone lists domains and hosts, not IP addresses.** Do not use it with
`reject_rbl_client`, `postscreen_dnsbl_sites` or any other connecting-IP check.

```bash
dig +short test.dnsbl.vspam.org       # permanent test entry: 127.0.0.2
dig invalid.dnsbl.vspam.org | grep status   # never listed: NXDOMAIN
```

To check a domain, put it in front of the zone name:
`dig +short example.com.dnsbl.vspam.org`. No answer means not listed.

The code says why a name is listed: `127.0.0.2` phishing, `.3` malware, `.4`
botnet C2, `.5` spam, `.6` Tor exit, `.7` aggregated. Add a score per code
rather than rejecting on any answer. `.6` and `.7` are context, and one list
should rarely be the only reason a message is refused.

## What each integration adds

| | What it adds to the sender-domain check above | Install |
|---|---|---|
| **[rspamd/](rspamd/)** | **The URLs in the message body**, a symbol per category, and the suspicious-but-not-listed verdict a DNS return code cannot express | 1 file, or the agent too |
| **[spamassassin/](spamassassin/)** | Links and sender domains, seven scored metas, kept current by a signed `sa-update` channel | `sa-update --channel` |
| **[ansible/](ansible/)** | The agent across a fleet, with a Postfix failure mode that lets mail through | one playbook |
| **[mailcow/](mailcow/)** | Compose override plus an rspamd drop-in | 2 files |

## One thing not to skip

Postfix defaults to `smtpd_policy_service_default_action = "451 4.3.5 Server
configuration problem"` on a 100-second timeout. If you use the agent's policy
service, set the failure mode **before** you add the dependency on it:

```conf
smtpd_policy_service_default_action = DUNNO
smtpd_policy_service_timeout = 10s
```

Otherwise the day the agent is restarting, upgrading or wedged, Postfix defers
every inbound message, 100 seconds at a time, until someone notices. A
blocklist that stops mail when it cannot be reached is worse than no blocklist.
The Ansible role does this for you.

## Tests

Docker, plus `ansible-playbook` for the Ansible suite. Nothing else.

```bash
./rspamd/test/run-tests.sh                  # real rspamd, agent and API mocked
./spamassassin/test/run-tests.sh --channel  # real spamassassin, real sa-update
./ansible/test/run-tests.sh                 # real Debian under systemd, real Postfix
```

They run against the real filters because untested rules do not belong in
anyone's mail path. `KEEP=1` on any of them leaves the containers up.

## If we get one wrong

<https://vspam.org/delist> — no account, no fee, reviewed by a human within 48
hours. False positives are the failure mode that matters and they are only
visible to the person affected, so telling us is the contribution.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

Code **AGPL-3.0** ([LICENSE](LICENSE)). The blocklist data is free to **query and act on** — commercially or not, no registration, no fee. **Redistributing** it (mirroring our zones, repackaging, reselling, embedding it in a product) needs a licence. Filtering your own mail
costs nothing however much of it there is. See [LICENSE-DATA](LICENSE-DATA).

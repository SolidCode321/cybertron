# GDPR: records and procedures

What the software does for data protection, and what the operator still has to do. Code alone does
not make a service compliant: **the checklist in section 1 is part of it**. Not reviewed by a lawyer.
The public notice is `#/privacy` (text in `frontend/src/site-copy.js`); keep the two in step.

## 1. Operator checklist
Before anyone outside the project signs up:

- [ ] Fill in `CONTROLLER_NAME`, `PRIVACY_EMAIL`, `HOSTING_REGION`, `EMAIL_PROVIDER` in `deploy/.env` and
      run `deploy/bootstrap.sh`. Until then the notice shows them as missing. Someone must read that inbox.
- [ ] Hosting: the live console is in **Sydney** (AWS ap-southeast-2). Australia has no EU adequacy
      decision, so either move the server to an EU region (simplest) or rely on the standard
      contractual clauses in the AWS data processing addendum and write a transfer assessment.
- [ ] Data processing agreements with the hosting and email providers, kept on file.
- [ ] The server's disk is encrypted. `deploy/aws/cybertron-console.yaml` does this; check it for a
      server made another way. Backups are plain files on that disk: encrypt any copy taken elsewhere.
- [ ] Have the notice, the terms and section 3 reviewed by a lawyer or the school's data protection officer.
- [ ] If the controller is outside the EU, check whether an EU representative is needed (Article 27).

## 2. Record of processing (Article 30)

| Purpose | Data | People | Legal basis | Kept |
|---|---|---|---|---|
| Accounts and households | email, password hash, display name, roles, plan, two-step secrets, optional Google account number | account holders, invited people | contract, 6(1)(b) | until deletion |
| Network protection | addresses, website names, ports, times, amounts, program | everyone who uses a protected computer | contract for the account holder; legitimate interest, 6(1)(f), for others | `FLOW_RETENTION_DAYS` (30) or less by plan |
| Program and file protection | program name, path, command line (secrets masked on the device), user name, file path and fingerprint | same | same | same |
| Warnings, incidents, normal-behaviour model | derived from the above | same | same | `ALERT_RETENTION_DAYS` (365) or less by plan |
| Service security | activity log, IP address, rate-limit counters | account holders | legitimate interest | 365 days |
| Emails | address, warning summary | account holders | contract; summaries: legitimate interest, can be turned off | not stored |
| Backups | all of the above | all | same as the source | newest 14 daily |

Removed devices are erased after `ALERT_RETENTION_DAYS`; unprocessable data after 7 days.
Recipients: hosting provider, email provider, Google (only for Google sign-in), DNS servers (reverse
lookups of contacted addresses), a webhook the household sets. Security measures: `docs/security/`, `#/security`.

## 3. Impact assessment, short form (Article 35)
An assessment is advisable: this is systematic monitoring and can reveal habits, including children's.

| Risk | What reduces it | What is left |
|---|---|---|
| Someone secretly monitors a partner, child or employee | installing needs that computer's admin password; the app is visible and listed; the notice, terms and add-device screen say to tell people | an admin of the computer can still misuse it |
| Browsing history leaks or is read by others | site names only, never content; strict separation by household; encrypted transport and disk; short retention | anyone invited to the household can see it |
| Secrets in command lines | common forms masked on the device before sending | unusual forms may get through |
| Wrong verdicts | warnings say why; "this is fine" corrects them; nothing is blocked without a person's choice | false alarms and misses happen |
| Account takeover | two-step sign-in, rate limits, password rules, revocable sessions | people who do not use two-step sign-in |

## 4. Requests from people (answer within one month)

| Request | How |
|---|---|
| Access, portability | Settings, Your data, Download my data (JSON). Members get their own profile and activity; device data comes from the owner. |
| Correction | Settings (name, email); Devices (computer name) |
| Erasure of an account | Settings, Your data, Delete my account. An owner's deletion removes the whole household. |
| Erasure of one computer | Devices: remove it, then Removed devices, Delete its data |
| Objection, restriction | remove the computer: its key stops working at once |
| Someone who uses a protected computer but has no account | confirm who they are, then contact the household owner; if needed erase the device |

Confirm identity through the account's own email address. Note the date, request and outcome.
Erased data can remain in backups for up to 14 days. **After restoring a backup, repeat every erasure
made since that backup**, so keep the list of erasure requests for at least 14 days.

## 5. If there is a breach
1. Contain it: stop access, change keys (`deploy/.env`), keep the logs.
2. Work out what data, how many people, since when.
3. Within **72 hours** of noticing, tell the data protection authority (CNIL in France: notifications.cnil.fr)
   unless a risk to people is unlikely.
4. If the risk is high, tell the people affected without undue delay, in plain words: what happened,
   what it means for them, what to do.
5. Write down every breach, also those not reported (Article 33(5)).

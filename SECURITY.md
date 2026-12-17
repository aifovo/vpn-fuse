<p align="center"><a href="SECURITY.md">English</a> | <a href="SECURITY.ru.md">Русский</a></p>

# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem. Send a private report
through GitHub: Security → Advisories → "Report a vulnerability" in this
repository.

Include:

- macOS version and the app or CLI version you tested;
- what you expected and what happened;
- steps to reproduce, if they are deterministic;
- whether the issue can expose traffic outside the tunnel.

## Scope

In scope:

- traffic that leaves a physical interface while protection is reported as on;
- ways to disarm the switch without administrator rights;
- privilege escalation through the installer, helper or sudoers rule;
- state or log files readable or writable by other users in a harmful way.

Out of scope:

- the VPN client itself, its protocol, configuration or server;
- macOS or `pf` bugs;
- social engineering and physical access;
- reports that require disabling protection first.

## What to expect

This is a small project maintained in spare time. An initial reply usually
takes a few days. Confirmed issues are fixed in a private branch and disclosed
after a release, with credit unless you ask otherwise.

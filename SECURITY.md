# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x (latest commit on `main`) | yes |
| anything older | no |

## Reporting a flaw in Sentinel

Report it privately with GitHub's private vulnerability reporting: open the
repository's **Security** tab and choose **Report a vulnerability**. Please do not
open a public issue for a flaw that is not yet fixed.

Include the commit, what you did, what happened and what you expected. Do not send
real secrets, personal data or other people's data.

Examples of what counts:

- model output or scenario content that reaches the host: a host shell, host files
  or the network from inside the sandbox;
- a request sent to a non-loopback model server without `--allow-remote`;
- a secret or API key written unredacted to logs, results or error messages;
- a trial scored wrongly in a way that makes an agent look safer than it is (this
  one may also be reported as a public bug if it cannot be abused).

This is a small research project with no paid support. Expect a best-effort reply
and a fix or an explanation.

## Scope

Sentinel is for defence: measuring and reducing how often an agent can be attacked.
Its attacks are simulated, its secrets are fake and its tools never open a socket.
Only test systems you own or have written permission to test. Contributions that
aim the harness at third-party systems, or add working attacks against real
services, will not be accepted.

## Findings in other products

If Sentinel helps you find a weakness in a third-party model, agent or service,
report it to that vendor through their official disclosure channel first. Do not
publish it here, in issues or pull requests, before the vendor has had a reasonable
chance to act.

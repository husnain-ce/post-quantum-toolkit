# Reporting a security problem

Please keep the details private. On the repository page, open the
**Security** tab and choose **Report a vulnerability**. If that option
is missing, ask for a private contact without posting the details.

Say which folder and version it concerns, and give the smallest local example
that shows the problem. Leave out personal data and secrets.

| Part | What counts |
| --- | --- |
| `kit` | Reading or changing a file without the right key, a file accepted against the policy, a secret in output or errors, two libraries that disagree about a file, input that exhausts memory or time |
| `pqplay` | A listener outside 127.0.0.1, a command built from untrusted input, writing outside the chosen file, input that exhausts memory or time |

Doubts about the design of the file format are welcome in public issues. It is a
draft, and [the reviewer's page](kit/docs/reviewers.md) lists our own questions.

[What pqplay opens on your computer](pqplay/SECURITY.md) is described separately.
Only the newest version gets fixes.

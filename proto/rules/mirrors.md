# Mirrors: artifacts whose live copy runs in an external system

Framework-owned (proto-update replaces this file). Read it when you edit something whose live version runs where this repo can't see or deploy it: a cloud routine prompt, a hosted agent config, a third-party workflow, a template stored in a SaaS tool.

`proto/mirrors/` holds the latest known copy of each such artifact. Create it with the first one: the artifact's file plus `proto/mirrors/register.md`, a table with the columns Mirror file | Live system | Deployed by | Verified. Keep the table current.

Every change follows these steps, in order:

1. Edit the mirror file in `proto/mirrors/` (and any `proto/context/` summary it affects).
2. Commit, with a worklog entry whose **Open state** says: "<file> edited, NOT deployed to <live system> yet".
3. A human deploys it to the live system (paste, upload, configure).
4. The change is verified live (dry run, or the first real run observed).
5. A worklog entry closes the open state, and the register's Verified date is updated.

Never call a mirrored change "deployed", only "edited", until steps 3 and 4 are confirmed. If the live behaviour contradicts the mirror, the live version has drifted: get the current live version and re-sync the mirror before editing anything.

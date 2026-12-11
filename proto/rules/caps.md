# Caps: keeping the record small

Framework-owned (proto-update replaces this file). Read it when a file passes its cap, or `proto/bin/check` reports one.

| File | Cap | When passed |
|---|---|---|
| `proto/STATE.md` | under 60 lines | Something in it belongs elsewhere: narrative → worklog, reasons → decisions, facts → memory. Rewrite it shorter. |
| `proto/memory/MEMORY.md` | 25 index lines | Merge overlapping facts (types `project` and `feedback` first), delete any fact that fails the qualification test today, in the same commit. Memory is a working set; history lives in git. |
| A fact file | 20 body lines | Split it into two facts, or cut what the repo already documents. |
| A worklog entry | 12 lines | Details belong in commit messages and files. Shorten it before committing (past entries stay as they are). |
| `proto/WORKLOG.md` | 500 lines | Move the oldest entries (keep at least the 10 newest) into `proto/archives/worklog-YYYY-MM.md` (append if that month's file exists) until the file is under 300 lines. Same commit as the entry that passed the cap. |
| `proto/decisions.md` | 500 lines | Same as the worklog, into `proto/archives/decisions-YYYY-MM.md`. DEC numbers never change. |

Archived entries keep their exact format, so the tag grep in AGENTS.md still finds them.

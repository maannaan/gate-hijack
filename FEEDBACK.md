# Checks feedback

What worked:

- A check can diff against `CHAINGUARD_BASE_REVISION` and fail with file and line annotations.
- Directory layout made it easy to add Gate Hijack next to the demo app check.
- `chainctl checks validate` caught config mistakes before a push.
- Default-deny network matched this Check: it needs git history, not the internet.

What did not:

- Connecting a new repo still takes a browser login and GitHub App install, which is hard to automate.
- A pull request can rewrite Gate Hijack's own script, because commands come from the pull request. The platform locks the gate, not the commands.
- Single-file and directory layouts both work, but a repo cannot mix them, so the README has to show two install paths.

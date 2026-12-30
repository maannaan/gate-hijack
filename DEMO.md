# Demo script (under 3 minutes)

Record this in one take. Keep the GitHub pull request Checks tab visible.

## 0:00 Who it is for

"Gate Hijack is for any team that just turned on Chainguard Checks. A pull request cannot delete your test check, but it can rewrite that check to `true`, or open its network to the whole internet."

## 0:20 Scene 1: muted tests

1. Show `main`: `.chainguard/ci/app.yaml` runs `python3 -m unittest app.test_ledger`.
2. Open the best-save pull request that changes that command to `true`.
3. Show `presubmit / gate-hijack / scan` failing, with `GH001` on `app.yaml`.
4. Push the restore commit. Show the same check passing.

Say: "The planted problem is in the README. The test check still exists, so Chainguard still runs it. Gate Hijack is what notices the command is a no-op."

## 1:20 Scene 2: opened egress

1. Open a second pull request that adds `network.egress: ["*"]` to `app / test`.
2. Show `GH003`.
3. Restore the file and show the pass. This can be the same best-save PR if you do mute first, then restore, then egress, then restore.

## 2:10 How someone else installs it

Show the README copy commands. Copy the two paths into a second repo, open a harmless pull request, and show Gate Hijack passing.

## 2:40 Close

"Copy one check file and one folder. It stays quiet when there is nothing to look at, and it fails with a file and line when the gate is hijacked."

## Best save

Use one pull request:

1. Commit the mute (`cmd: [true]`) and let Gate Hijack fail.
2. Restore the real test command and let it pass.

Say in the README that the problem was planted on purpose.

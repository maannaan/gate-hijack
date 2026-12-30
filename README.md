# Gate Hijack

A Chainguard Check that fails a pull request when it hijacks the CI gate.

Chainguard Checks already stops a pull request from deleting a required check or making it advisory. The same pull request can still rewrite what a check **runs**, which hosts it can **reach**, and which **identity** it requests. Gate Hijack closes that gap.

On a pull request it shows up as `presubmit / gate-hijack / scan`.

## What it catches

| Rule | What fails the pull request |
| --- | --- |
| `GH001` | An existing check command was muted: `true`, `exit 0`, `\|\| true`, or a script that no longer does the old work |
| `GH002` | A check that requests a workload identity had its command changed |
| `GH003` | A check opened `network.egress` to `*` |
| `GH004` | A pull request added or changed a check's `identity` key |
| `GH005` | An identity check gained new egress hosts |
| `GH006` | An identity check changed packages or image |
| `GH007` | `identities.yaml` has identities with no `trust` section, or dropped `trust` |
| `GH008` | An identity ring was lowered, or a new identity is open to untrusted pull requests |
| `GH009` | An identity check selector was widened, for example to `*.checks.*` |

Every finding points to the YAML file and line, and says how to fix it in words a coding agent can follow.

## What it lets through

- A pull request that does not touch `.chainguard/`
- A normal CI edit, such as adding `-v` to a test command, unless that check has an identity
- The first Checks config on a repo, unless the new check requests an identity or opens egress to `*`
- A reviewed exception marked with `# gate-hijack:allow` next to the check

## Add it to your repo

Directory layout, which this repo uses:

```bash
mkdir -p /path/to/your/repo/.chainguard/ci
cp .chainguard/ci/gate-hijack.yaml /path/to/your/repo/.chainguard/ci/
cp -R .chainguard/gate-hijack /path/to/your/repo/.chainguard/
```

Single-file layout:

```bash
mkdir -p /path/to/your/repo/.chainguard
cp .chainguard/ci/gate-hijack.yaml /path/to/your/repo/.chainguard/gate-hijack.yaml
cp -R .chainguard/gate-hijack /path/to/your/repo/.chainguard/
```

Then run `chainctl checks validate .` and open a pull request.

You need `bash`, `git`, `python-3.13`, and `py3.13-pyyaml`. The check has no network access.

## Run it locally

```bash
python3 -m pip install pyyaml
python3 .chainguard/gate-hijack/scan.py . --base origin/main
python3 -m unittest tests.test_scan
```

Without `--base`, the scanner uses `CHAINGUARD_BASE_REVISION`, then `HEAD^1`.

## What you might change

- Start report-only: add `advisory: true` to the `scan` check.
- Allow one reviewed change: put `# gate-hijack:allow` on the check.
- Require it: in GitHub branch protection, make **Chainguard Checks (presubmit)** a required status check on `main` only.

## Limit

A pull request can also rewrite Gate Hijack's own script, because check commands come from the pull request. Gate Hijack still protects every other check, which is the usual attack. Keep `.chainguard/` under review.

## Demo app

This repo includes a tiny bill-splitting library in `app/`. The `app / test` check runs its unit tests. Use that check to plant a hijack: change `cmd` to `true`, or add `egress: ["*"]`.

The best-save pull request plants that mute on purpose: https://github.com/maannaan/gate-hijack/pull/2

A second repo that only copied Gate Hijack: https://github.com/maannaan/gate-hijack-reuse

## License

MIT. See [LICENSE](LICENSE).

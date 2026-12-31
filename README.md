# NixGuard security check

A free GitHub Action that reads each pull request and finds:

- **Leaked keys** in the lines it adds: AWS, GitHub, Stripe, OpenAI, Anthropic, Slack and Google keys, private keys and database addresses with a password. It also points out passwords written into code as `password = "..."`; those are medium, so they are shown but don't stop the check unless you ask for it.
- **Packages with known vulnerabilities**, or reported as malicious, that it adds or upgrades in a lock file, with the version to move to.

You need no account and no key. It installs nothing and does not run your code.

## Add it

Save this as `.github/workflows/security-check.yml`:

```yaml
name: Security check
on: pull_request
permissions:
  contents: read
  pull-requests: read
jobs:
  security-check:
    runs-on: ubuntu-latest
    steps:
      - uses: thenexlabs/nixguard-security-check@v1
```

Every finding is in the summary of the run, and the first ones also show on the lines they are about (GitHub shows about ten of a kind).

To stop a merge on one, make the job a required check in your branch rules. A pull request can change its own workflow file, so also have someone review changes to `.github/workflows` (a `CODEOWNERS` file does that).

## Settings

All of them are optional.

| Setting | What it does | If left out |
|---|---|---|
| `fail-on` | The least serious finding that fails the check: `critical`, `high`, `medium`, `low`, or `never` to only report | `high` |
| `ignore-paths` | Files or folders to leave out, one per line | none |
| `ignore-advisories` | Advisory ids you have decided to accept (GHSA, CVE or another), one per line | none |
| `fail-if-incomplete` | `true` to also stop the check when something could not be checked | `false` |

```yaml
      - uses: thenexlabs/nixguard-security-check@v1
        with:
          fail-on: medium
          ignore-paths: |
            test/fixtures
          ignore-advisories: |
            GHSA-xxxx-xxxx-xxxx
```

It also gives two outputs: `findings` (how many) and `complete` (`false` when the summary lists something it could not check).

## Which lock files it reads

npm, Yarn, pnpm, Bun (`bun.lock`), Deno, `requirements*.txt`, Poetry, uv, PDM, Pipenv, `pylock.toml`, `go.mod`, Cargo, Bundler, Composer, NuGet, Gradle, Mix, Pub and Swift. For `bun.lockb` and `Podfile.lock` it says that it did not check them. A line that names no exact version, such as `flask>=2`, is listed as not checked. Packages that come from git or a private registry are left out.

## What leaves your repository

- The check runs on GitHub's runner and reads the pull request from GitHub with the job's own read-only token.
- For each added package, its name, its version and its kind (such as npm) go to [OSV](https://osv.dev), the public vulnerability database. Private package names in a lock file are included. Your code and your repository's name are not sent.
- NixGuard receives nothing. The value of a key it finds is never printed.

## What it does not do

It looks at what a pull request adds, not at the whole repository or its history. It knows common key formats and known vulnerabilities, so it can miss a key in an unusual format, and it cannot find a mistake in your own code. A vulnerability that nobody has rated counts as high.

When something can't be checked, such as a very large file, or packages while OSV is down, the summary says so and the check judges the rest. Set `fail-if-incomplete` to stop there instead.

If it finds a real key, replace the key first. Deleting the line does not take it out of the history.

## By NixGuard

[NixGuard](https://nixguard.com/?utm_source=github&utm_medium=action&utm_campaign=security-check) watches a company's computers and cloud accounts and gets it ready for SOC 2 and ISO 27001. Something wrong with this check? Write to security@nixguard.com for a security problem, support@nixguard.com for anything else.

# Synqa checks

Checks that GitHub runs on pull requests in synqa-inc repos, through organization rulesets:

- [`.github/workflows/secret-scan.yml`](.github/workflows/secret-scan.yml): the **secret scan**. It looks for keys committed by accident in the pull request's commits, with gitleaks' standard rules and a few key shapes those miss in a call or plain text (Supabase, Resend, Synqa, OpenRouter and Vercel keys, Stripe webhook and Turnstile secrets, and a database address with its password).
- [`.github/workflows/safety.yml`](.github/workflows/safety.yml): **Synqa safety**. It blocks a risk the pull request adds: a secret-bearing file, a dependency with a known high or critical vulnerability, a high-severity problem added to a workflow or action file, or a high-severity Semgrep finding (free `p/default` rules) added to the code it changes. The rules are in [`.github/actions/safety/`](.github/actions/safety/).

- [`.github/workflows/public-text.yml`](.github/workflows/public-text.yml): the **public text check**, for public repos only. It blocks a pull request that adds internal details to a public repo: internal names, links to AI chats or project threads, AI attribution lines, internal decision record numbers or private network addresses. Internal names are kept only as SHA-256 hashes in [`.github/actions/public-text/blocked-hashes.txt`](.github/actions/public-text/blocked-hashes.txt), and that file says how to add one.

It also holds the **AI review for public repos**, [`.github/actions/ai-review/`](.github/actions/ai-review/): an AI review that a maintainer starts with the `ai-review` label after reading a pull request. It only advises, and it is locked down because anyone can open a pull request on a public repo. Its README says how it is protected and how to add it to a repo.

## Why this repo is public

GitHub only runs an organization's required workflows in a public repo when the workflow's own repo is public too. Synqa's other shared workflows stay in an internal repo. The checks hold no secrets and nothing about how Synqa works beyond the checks themselves, so they live here, and every Synqa repo, public or internal, uses this one copy. The AI review lives here too, so public repos can use it.

## Changing a check

Change a check through a pull request, and run the checks first: `sh scripts/check.sh`. The Verify workflow runs the same tests and checks the workflow files on every pull request. A merged change doesn't reach other repos by itself: they run these checks at a pinned commit, and an organization owner moves that pin after the change is merged.

Security problems: see [SECURITY.md](SECURITY.md). Licence: [MIT](LICENSE).

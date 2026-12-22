# Contributing

## Workflow

Every change reaches `main` through a pull request, including the maintainer's own.

1. Branch from the latest `main` (from your fork if you are not a maintainer). Name the branch `<type>/<short-name>`, for example `fix/sample-reload`, using the [types](#types) below.
2. Make one logical change. Unrelated fixes go in their own pull request.
3. Run `npm test` and `npm run build`.
4. Open a pull request against `main` and fill in the template: what changed, how you checked it, and what you could not check. Open it as a draft if it is not ready.
5. Merge once the checks pass. Pull requests are merged with **Squash and merge**, so the pull request title becomes the commit message on `main` and has to follow the [commit convention](#commit-messages). Delete the branch afterwards.

Never commit capture files (`.pcap`, `.pcapng`, `.cap`). They can contain passwords, cookies and internal addresses. Samples are generated in code (`src/core/sample.ts`).

## Checks and deployment

| Workflow | Runs on | What it does |
|---|---|---|
| CI (`ci.yml`) | Pull requests | Core tests, type check and build, and no capture files |
| PR title (`pr-title.yml`) | Pull requests | The title follows the commit convention |
| Deploy to GitHub Pages (`pages.yml`) | Pushes to `main` | Tests and builds again, then publishes the site |

Merging is releasing: the live site updates about a minute after a merge. If something breaks, revert the pull request rather than pushing a fix straight to `main`.

## Text and translations

Every sentence the app shows lives in `src/i18n`, one file per language. Code in `src/core` and `src/ui` never contains display text; it reads from the dictionary it is given.

- `ko.ts` defines the shape (`Messages`). Every other language file must match it, and `npx tsc` fails if a key is missing.
- Write each language naturally. Do not translate sentence by sentence: the friendly tone of the explanations is the point of the tool.
- Protocol terms stay as they are in every language (`SYN`, `Client Hello`, `EtherType`).

To add a language:

1. Copy `src/i18n/en.ts` to `src/i18n/<code>.ts` and rewrite the text.
2. Register it in `LOCALES` and `LOCALE_NAMES` in `src/i18n/index.ts`. It then appears in the language menu.

## Commit messages

[Conventional Commits](https://www.conventionalcommits.org/), written in English. This applies to pull request titles; commits inside a branch are squashed, so they only need to be readable.

```
<type>(<scope>): <summary>

<optional body: what changed and why>
```

- **Summary**: imperative mood, lower case, no trailing period, 72 characters or fewer.
- **Body**: only when the reason isn't obvious from the summary.

### Types

| Type | Use for |
|---|---|
| `feat` | A new capability the user can see |
| `fix` | A bug fix |
| `docs` | README, guides, comments only |
| `style` | Formatting or CSS-only visual tweaks with no behavior change |
| `refactor` | Code change that neither fixes a bug nor adds a feature |
| `test` | Adding or fixing tests |
| `chore` | Tooling, dependencies, repository settings |

### Scopes

| Scope | Area |
|---|---|
| `core` | Capture reader, dissectors, conversation grouping (`src/core`) |
| `ui` | React screens and styles (`src/ui`) |
| `server` | Live capture helper (`server`) |
| `i18n` | Explanatory text and translations (`src/i18n`) |

Scope is optional for changes that span the whole repository.

### Examples

```
feat(core): dissect NTP packets
fix(core): stop flagging TCP keep-alives as retransmissions
feat(ui): add step-by-step scenario mode
docs: explain live capture requirements on Linux
chore: bump vite to 7.4
```

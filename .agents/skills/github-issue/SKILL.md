---
name: github-issue
description: Investigate, draft, create or edit Rustleaks GitHub issues, including duplicate searches and done-when criteria. Use for issue work, not implementation, commits, reviews, pull requests or merges.
---

# Rustleaks GitHub issues

Follow [Issues](../../../CONTRIBUTING.md#issues) in `CONTRIBUTING.md`. It
says what belongs in an issue, which form to use, when a difference from
Gitleaks is a defect, and how labels work.

## Find work

Open issues are the list of work. Take them by priority label:

```sh
gh issue list --label "priority: high"
gh issue list --label "priority: medium"
gh issue list --label "priority: low"
```

Pick one that no open pull request already handles (`gh pr list --search
"<issue-number>"`). Read it with its comments, then check it as described
below before writing code.

## Investigate first

The repository is `joshgarnett/rustleaks`. Search before drafting:

```sh
gh issue list --state all --search "<distinct problem terms>"
gh pr list --state all --search "<distinct problem terms>"
gh issue view <issue-number> --comments
```

Compare an existing issue with the current tree, the documentation and the
relevant tests before you treat it as current. Never invent an issue
number.

## Draft

Use the matching form under `.github/ISSUE_TEMPLATE/` and keep its required
fields and title prefix (`bug: ` or `feat: `). Use only synthetic or
reviewed public data.

Fill in every required field of the form. [Before opening an
issue](../../../CONTRIBUTING.md#before-opening-an-issue) says what each form
needs. Say when the issue is done. Report checks already run when they help
establish the problem.

Write for a reader with no other context: give the commit or version, a
reproduction that runs as written, the files and functions involved, any
design choice still open, and links to related issues by number. Leave out
private notes, plans and how the problem was found. Propose one priority
label from the [label table](../../../CONTRIBUTING.md#issue-labels).

## Keep issues current

- When a change resolves an issue, the pull request says `Closes #N`.
- When a change fixes part of an issue, edit the issue so it describes only
  what is left, and say which pull request fixed the rest.
- When a check shows that an issue's reproduction, counts or file references
  are stale, update them, with the commit you checked.

## Authority

Reading and drafting need no approval. Creating, editing, closing, labeling,
assigning or commenting on a real issue needs a user request for that exact
action. Without it, stop with the draft. After an action, run
`gh issue view <issue-number>` and report the URL and state.

---
name: github-issue
description: Investigate, draft, create or edit Rustleaks GitHub issues, including duplicate searches and done-when criteria. Use for issue work, not implementation, commits, reviews, pull requests or merges.
---

# Rustleaks GitHub issues

Follow [Issues](../../../CONTRIBUTING.md#issues) in `CONTRIBUTING.md`. It
says what belongs in an issue, which form to use, when a difference from
Gitleaks is a defect, and how labels work.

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

## Authority

Reading and drafting need no approval. Creating, editing, closing, labeling,
assigning or commenting on a real issue needs a user request for that exact
action. Without it, stop with the draft. After an action, run
`gh issue view <issue-number>` and report the URL and state.

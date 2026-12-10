# Governance

## Roles

- **Users** run GuardianAngel and file issues.
- **Contributors** submit pull requests, reviews, docs and triage.
- **Maintainers** review and merge, cut releases and handle security reports. Current maintainers: [@vvipinthomas](https://github.com/vvipinthomas). Contributors with a sustained record of high-quality reviews and changes are invited to become maintainers.

## Decisions

Most decisions happen in issues and pull requests by lazy consensus: if nobody objects within a reasonable time, the change proceeds. Larger changes (new runtime dependencies, storage engines, authentication or cryptography changes, licence questions) start as an issue labelled `rfc` and stay open for at least a week. If consensus can't be reached, the maintainers decide and record why.

## Security-sensitive code

Changes to authentication, SSO, the keystore and KMS adapters, cryptography, guardrails, sandboxing of repository code, and CI workflows need review by two maintainers once the project has two or more. Releases are cut from protected tags by maintainers only.

## Governed use of AI in this project

GuardianAngel exists to make AI use safe, so we hold ourselves to the same standard:

- **AI-assisted contributions.** Contributors may use AI tools but remain fully accountable for what they submit, must understand and test it, and must have the right to contribute it. Substantial AI generation is disclosed in the PR description. Reviews never rely on AI alone.
- **No secrets to AI tools.** Never paste vulnerability details from private advisories, credentials or user data into third-party AI services.
- **The product follows its own rules.** Features that send data to model providers must go through the gateway's guardrails, budgets and audit log — there are no side channels.

## Code of Conduct and licence

Everyone follows the [Code of Conduct](CODE_OF_CONDUCT.md). All contributions are under the [Apache License 2.0](LICENSE), certified per commit with a DCO sign-off.

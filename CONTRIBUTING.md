# Contributing to Trio

Thank you for helping. Trio is pre-alpha, so open an issue to discuss a change before a large pull request.

## License of contributions

Trio is licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT), at your option. Contributions come in under the same terms they go out under: unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in Trio by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions. You keep the copyright in your work.

## Sign off every commit

Every commit carries a sign-off under the [Developer Certificate of Origin 1.1](DCO) (also at https://developercertificate.org): a `Signed-off-by:` line with your name and the email the commit is authored with. By adding it you certify each of the certificate's points (a) to (d): in short, that you have the right to submit the change under the project's license, and that the contribution and your sign-off are public and kept indefinitely.

Git adds the line for you when you commit with `-s`:

```sh
git commit -s -m "Describe the change"
```

To sign off commits you already made, amend the last one with `git commit --amend -s --no-edit`, or sign off a whole branch with `git rebase --signoff origin/main`. The DCO check refuses a pull request with a commit that lacks a sign-off matching its author's email; `python3 tools/dco_check.py origin/main HEAD` runs it locally.

## What may come in

Code reused from elsewhere must be under a permissive license, such as MIT, BSD, ISC, Zlib, or Apache-2.0, with its notices kept. Never submit code read, copied, translated, or adapted from GPL, LGPL, AGPL, MPL, or other copyleft projects, or code with no license or an unclear one: Trio stays permissive, so anyone can build on it under the terms above. See [the decisions](docs/decisions.md#license-and-reuse).

## Code from another codebase

Trio is published under a permissive license, so whatever comes in is published for good. Code drawn from another codebase, including an application built on Trio, must arrive as a generic mechanism written for Trio. It carries none of that codebase's business rules or procedures, proprietary interfaces (endpoint paths, payloads, field names, error keys), schemas, configuration values, names, or data. Write it fresh from a generic description of the mechanism rather than copying the code and renaming it, and say in the pull request what was generalized.

## Mechanism, not policy

Trio holds no policy values and no defaults: applications choose them in their profile. A change that needs a new limit, lifetime, or size cap adds it to the engine's policy and as a blank to the template profile in `profiles/template`, rather than choosing a number in Trio. See [the decisions](docs/decisions.md#profiles-and-policy).

## Checks

Pull requests must pass formatting, Clippy with warnings as errors, the tests, the license check, the template check, the browser (`wasm32-unknown-unknown`) build and lint of `trio-i18n`, and the DCO check, as listed in the [README](README.md#develop).

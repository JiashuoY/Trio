# Contributing to Trio

Thank you for helping. Trio is pre-alpha, so open an issue to discuss a change before a large pull request.

## Accept the contributor license agreement

Trio is licensed under the AGPL-3.0, and the project owner also offers it under other terms, such as a commercial license. To make that possible, every contributor accepts the [Trio Contributor License Agreement](CLA.md). You keep the copyright in your work; the agreement lets the project owner license it under any terms.

Accept it once by adding this line to [CLA-SIGNATURES](CLA-SIGNATURES) in your first pull request, opened from your own GitHub account:

```text
<your GitHub login> <the email your commits are authored with> 1.0
```

The CLA check refuses any pull request with a commit whose author email is not listed there.

## What may come in

Code reused from elsewhere must be under a permissive license that allows closed-source use, such as MIT, BSD, ISC, Zlib, or Apache-2.0, with its notices kept. Never submit code read, copied, translated, or adapted from GPL, LGPL, AGPL, MPL, or other copyleft projects, or code with no license or an unclear one: the project owner could not license it under other terms. See [the decisions](docs/decisions.md#license-and-reuse).

## Mechanism, not policy

Trio holds no policy values and no defaults: applications choose them in their profile. A change that needs a new limit, lifetime, or size cap adds it to the engine's policy and as a blank to the template profile in `profiles/template`, rather than choosing a number in Trio. See [the decisions](docs/decisions.md#profiles-and-policy).

## Checks

Pull requests must pass formatting, Clippy with warnings as errors, the tests, the license check, the template check, the browser (`wasm32-unknown-unknown`) build and lint of `trio-i18n`, and the CLA check, as listed in the [README](README.md#develop).

# Changelog

All notable changes to Vaultsmith are documented here. Release Please maintains this file from Conventional Commits.

## Unreleased

### Installation and Upgrading

- Proofs are disabled by default. To enable rotation attestations, provision a Secret with the fixed `keyring.json` data key and set `proofs.enabled` plus `proofs.existingSecret`; do not put key material in Helm values or environment variables.
- Proofs use `PUBLIC_BASE_URL` as the issuer and reload a valid changed keyring without restart. A malformed replacement keeps the previous valid keyring active.
- When proofs are disabled, normal encrypt, decrypt, and rotate behavior remains available and no signing Secret is required.

## [1.0.3](https://github.com/Forgeplane-io/vaultsmith/compare/v1.0.2...v1.0.3) (2026-12-08)


### Bug Fixes

* **helm:** preserve image tags with digests ([2871054](https://github.com/Forgeplane-io/vaultsmith/commit/28710540f4aaa0b1c541526fd3d6415abc145805))

## [1.0.2](https://github.com/Forgeplane-io/vaultsmith/compare/v1.0.1...v1.0.2) (2026-10-30)


### Bug Fixes

* **helm:** support existing Valkey Secrets ([28d5e30](https://github.com/Forgeplane-io/vaultsmith/commit/28d5e30ef0ca768cd98e334f5cbb2e9f6127a944))

## [1.0.1](https://github.com/Forgeplane-io/vaultsmith/compare/v1.0.0...v1.0.1) (2026-10-28)


### Bug Fixes

* **attestation:** measure canonical binding bytes ([962e965](https://github.com/Forgeplane-io/vaultsmith/commit/962e965f9bb603c775c0c36d1690f0c41963356c)), closes [#187](https://github.com/Forgeplane-io/vaultsmith/issues/187)
* **auth:** preserve valid no-refresh sessions ([7e73642](https://github.com/Forgeplane-io/vaultsmith/commit/7e736424731c5b5ab003f7f315cdb6782ad79c0f))
* **auth:** use the current CSRF cookie ([aa1c5e6](https://github.com/Forgeplane-io/vaultsmith/commit/aa1c5e6c0646cc080274ae96bac2a289e96470c2))
* **frontend:** keep selected proof requirements visible ([d9dc248](https://github.com/Forgeplane-io/vaultsmith/commit/d9dc24801f3c946c3b3f2a5880fdd313ef48788e)), closes [#189](https://github.com/Forgeplane-io/vaultsmith/issues/189)
* **generate:** accept quoted email SANs ([fa6ceac](https://github.com/Forgeplane-io/vaultsmith/commit/fa6ceac57c1782be60360d298c76d0a4e7b9c77c)), closes [#188](https://github.com/Forgeplane-io/vaultsmith/issues/188)
* **helm:** reject Valkey fullname collisions ([2d8e912](https://github.com/Forgeplane-io/vaultsmith/commit/2d8e912b064d10e1d6b3e277feeb9b1f93a19727))
* **release:** keep releases draft until verification ([0854d99](https://github.com/Forgeplane-io/vaultsmith/commit/0854d99289ce1857c37a680f186be45e333b3b69))


### Performance

* **attestation:** avoid full-envelope digest copies ([37a0a97](https://github.com/Forgeplane-io/vaultsmith/commit/37a0a9703b8db177f0b11d448a901955237ef8dc)), closes [#190](https://github.com/Forgeplane-io/vaultsmith/issues/190)

## [1.0.0](https://github.com/Forgeplane-io/vaultsmith/compare/v0.9.5...v1.0.0) (2026-10-28)


### ⚠ BREAKING CHANGES

* **authz:** Protected/native rotation now requires reviewed directed rotation:<source>:<destination> rotate grants. Direct decrypt/encrypt rights no longer authorize rotation. Migrate policies before enabling these flows; rolling back to old binaries can restore implicit rotation authority.

### Features

* **authz:** require explicit rotation grants ([621ab7b](https://github.com/Forgeplane-io/vaultsmith/commit/621ab7b06cf63e2634b6f3d4d8ca24d81a45f9e6))

## [0.9.5](https://github.com/Forgeplane-io/vaultsmith/compare/v0.9.4...v0.9.5) (2026-10-27)


### Bug Fixes

* **api:** align attestation size contract ([af7a670](https://github.com/Forgeplane-io/vaultsmith/commit/af7a670adb7594c1abd9b3629ca7f6fe77553312))
* **auth:** validate Redis connection addresses ([a585a29](https://github.com/Forgeplane-io/vaultsmith/commit/a585a298598d49c0f6fc227506d607ed4ca944ff))

## [0.9.4](https://github.com/Forgeplane-io/vaultsmith/compare/v0.9.3...v0.9.4) (2026-10-27)


### Bug Fixes

* **auth:** hash pre-authentication session references ([a90686b](https://github.com/Forgeplane-io/vaultsmith/commit/a90686bf3b6d14cb46f0fbf8e77d302e055015e8))

## [0.9.3](https://github.com/Forgeplane-io/vaultsmith/compare/v0.9.2...v0.9.3) (2026-10-10)


### Bug Fixes

* **deps:** defer API-generator TypeScript majors ([033268f](https://github.com/Forgeplane-io/vaultsmith/commit/033268f97b715bd024b1f502240f9669c64b476d))
* **vault:** bound header field splitting ([9a8c3b0](https://github.com/Forgeplane-io/vaultsmith/commit/9a8c3b0f57e1bdde2f5f9a37c3910cdbfe260faf))

## [0.9.2](https://github.com/Forgeplane-io/vaultsmith/compare/v0.9.1...v0.9.2) (2026-10-09)


### Bug Fixes

* **auth:** preserve browser claim freshness ([dc48dae](https://github.com/Forgeplane-io/vaultsmith/commit/dc48dae39103c68829e2114a8a8499bf8461352e))

## [0.9.1](https://github.com/Forgeplane-io/vaultsmith/compare/v0.9.0...v0.9.1) (2026-10-08)


### Bug Fixes

* **attestation:** bound JSON container nesting ([2e5578d](https://github.com/Forgeplane-io/vaultsmith/commit/2e5578db267b6afae9087d5ac5a4282f6c141a23))
* **auth:** bind browser sessions to relying party ([7879619](https://github.com/Forgeplane-io/vaultsmith/commit/7879619b52c15cc28e2e00f80c1014a012535b4c))
* **auth:** honor issuer JWKS trust expiry ([3a706d2](https://github.com/Forgeplane-io/vaultsmith/commit/3a706d25e70a82aadf9bb38659095a969677c2c9))
* **http:** interrupt uploads at request deadlines ([92139b0](https://github.com/Forgeplane-io/vaultsmith/commit/92139b0837a14afc457f96e1c6c16f3d25b8d31b))
* **mcp:** bound verification body admission ([8b6214f](https://github.com/Forgeplane-io/vaultsmith/commit/8b6214fc2981783fde4175929b438465828a0830))
* **mcp:** bound X.509 collection decoding ([fabb2f3](https://github.com/Forgeplane-io/vaultsmith/commit/fabb2f39bb87f5dc36e3f23c3b629b083901d7ef))
* **release:** bind builds to validated commits ([c86621b](https://github.com/Forgeplane-io/vaultsmith/commit/c86621bf1ac92034f5c70b8a1c4877560cfdf042))
* **release:** bind chart defaults to image digests ([89a7ac5](https://github.com/Forgeplane-io/vaultsmith/commit/89a7ac5d4dd77d8008d7292f5fe0bb9c9c2e637f))
* **release:** sign chart manifests by digest ([fbabcdb](https://github.com/Forgeplane-io/vaultsmith/commit/fbabcdb55959fd541d67d5278578603265c4490d))
* **release:** sign locally produced checksums ([59e82b5](https://github.com/Forgeplane-io/vaultsmith/commit/59e82b5f6c56077635bac175b7ffa348dc0286c4))
* **server:** default off-mode binding to loopback ([77a08b7](https://github.com/Forgeplane-io/vaultsmith/commit/77a08b72d6c466bb3006b60e9ee27685139dc5dd))
* **vault:** avoid delimiter-sized parser slices ([0d94810](https://github.com/Forgeplane-io/vaultsmith/commit/0d948100b3202dd7de9c07bf6c64c1723141b7a2))

## [0.9.0](https://github.com/Forgeplane-io/vaultsmith/compare/v0.8.1...v0.9.0) (2026-10-04)


### Features

* **frontend:** copy generated Ansible snippets ([d442a21](https://github.com/Forgeplane-io/vaultsmith/commit/d442a211b700a0977d96bd53e4c0d1d1c23b4517))


### Bug Fixes

* **api:** align attestation contract with runtime ([2576d9a](https://github.com/Forgeplane-io/vaultsmith/commit/2576d9a0530c54a6458b573ddac4417ad154161b)), closes [#108](https://github.com/Forgeplane-io/vaultsmith/issues/108)
* **attestation:** honor lease-origin cancellation ([9a62062](https://github.com/Forgeplane-io/vaultsmith/commit/9a62062393dd18b2358a8caa9cce2f5aeeda8730)), closes [#104](https://github.com/Forgeplane-io/vaultsmith/issues/104)
* **build:** honor container target platforms ([51affce](https://github.com/Forgeplane-io/vaultsmith/commit/51affceebadf4b33844ed4268beb1c038357b244)), closes [#101](https://github.com/Forgeplane-io/vaultsmith/issues/101)
* **ci:** include IdP Caddyfile in native integration ([cdbce8e](https://github.com/Forgeplane-io/vaultsmith/commit/cdbce8ed7517af5c8d79ed49b74d3fdd571165fa)), closes [#111](https://github.com/Forgeplane-io/vaultsmith/issues/111)
* **deps:** ignore invalid redisstore updates ([a33eff4](https://github.com/Forgeplane-io/vaultsmith/commit/a33eff48c8c0e85d599e5687bf801d013caf399d))
* **deps:** patch API generator brace-expansion ([385196d](https://github.com/Forgeplane-io/vaultsmith/commit/385196dd445e55afc903ff044652edf946d7b91f))
* **frontend:** allow cancelling generated material ([2720771](https://github.com/Forgeplane-io/vaultsmith/commit/272077165b1ee4c628c64ac1f9901c47dc5951f9))
* **frontend:** make size-limit errors accessible ([3dae9a9](https://github.com/Forgeplane-io/vaultsmith/commit/3dae9a9296925f087c918d92a871ba42e537cb20))
* **frontend:** reject terminal unpaired high surrogates ([8dd9d80](https://github.com/Forgeplane-io/vaultsmith/commit/8dd9d80bbeb035f6f049ec70db9d9f05baded615)), closes [#112](https://github.com/Forgeplane-io/vaultsmith/issues/112)
* **frontend:** scope proof state to active workbench ([0d8b5b7](https://github.com/Forgeplane-io/vaultsmith/commit/0d8b5b7134d78126b7caef99bc7f88adc4e2a805)), closes [#106](https://github.com/Forgeplane-io/vaultsmith/issues/106)
* **frontend:** surface profile discovery failures ([2453384](https://github.com/Forgeplane-io/vaultsmith/commit/2453384d32a20c584c732e092e11323a35a40994)), closes [#107](https://github.com/Forgeplane-io/vaultsmith/issues/107)
* **generate:** preserve URI SAN spellings ([83c038b](https://github.com/Forgeplane-io/vaultsmith/commit/83c038bb6f890e1f6cf2e036c1ed55ab5ba371db))
* **mcp:** reject nested metadata duplicates ([db017e8](https://github.com/Forgeplane-io/vaultsmith/commit/db017e8133183c2aaa48c8f110c98e1d4174612f)), closes [#109](https://github.com/Forgeplane-io/vaultsmith/issues/109)
* **metrics:** record MCP operation outcomes ([349c753](https://github.com/Forgeplane-io/vaultsmith/commit/349c7532adf0a3b7f50f4b8e4d565175f422f91c)), closes [#110](https://github.com/Forgeplane-io/vaultsmith/issues/110)
* **server:** wait for HTTP shutdown draining ([d1015b8](https://github.com/Forgeplane-io/vaultsmith/commit/d1015b846d841b48d9ca3173cd21263453f58381)), closes [#103](https://github.com/Forgeplane-io/vaultsmith/issues/103)
* **web:** forward attestation discovery ([626d9c9](https://github.com/Forgeplane-io/vaultsmith/commit/626d9c9aae3cc9a83183245126821073937f4e94)), closes [#102](https://github.com/Forgeplane-io/vaultsmith/issues/102)


### Refactoring

* **backend:** trim unused APIs and adapters ([37ee8d4](https://github.com/Forgeplane-io/vaultsmith/commit/37ee8d4df61b0c62a7309054e528f472633f8859)), closes [#114](https://github.com/Forgeplane-io/vaultsmith/issues/114)

## [0.8.1](https://github.com/Forgeplane-io/vaultsmith/compare/v0.8.0...v0.8.1) (2026-09-22)


### Bug Fixes

* **api:** allow patched js-yaml updates ([45a3708](https://github.com/Forgeplane-io/vaultsmith/commit/45a37086f76ac5d282d353b03b8259772ccd114a))
* **api:** update js-yaml override ([61b3ef6](https://github.com/Forgeplane-io/vaultsmith/commit/61b3ef6e8fbacb18151bc42fed0f7b3e33dfaaef))

## [0.8.0](https://github.com/Forgeplane-io/vaultsmith/compare/v0.7.1...v0.8.0) (2026-09-01)


### Features

* **chart:** load OIDC client IDs from Secrets ([7b1e996](https://github.com/Forgeplane-io/vaultsmith/commit/7b1e9961f035ea5c9bba01a5802b9486635f0659))

## [0.7.1](https://github.com/Forgeplane-io/vaultsmith/compare/v0.7.0...v0.7.1) (2026-08-25)


### Bug Fixes

* **ci:** refresh embedded frontend entrypoint ([b9b8456](https://github.com/Forgeplane-io/vaultsmith/commit/b9b8456a8e8305300ba96b1c2a82cf2ad3f556a6))
* **ci:** remove embedded frontend diff gate ([aa892c4](https://github.com/Forgeplane-io/vaultsmith/commit/aa892c40f630325b71a38c771ed21c8521dea681))
* **ci:** use root Go version for API contract ([2d68aba](https://github.com/Forgeplane-io/vaultsmith/commit/2d68abad7828ea5ce59f67148a88a49c8763d4de))
* **generate:** preserve IPvFuture URI SANs ([7f53c48](https://github.com/Forgeplane-io/vaultsmith/commit/7f53c487e054fd9fdd2517743174719f459e8b23))


### Refactoring

* **ansiblevault:** share envelope serialization ([9296491](https://github.com/Forgeplane-io/vaultsmith/commit/9296491a03a8045c4fb20ee19062b366c8fed825))
* **attestationkeyring:** share bounded file reader ([f0af3ff](https://github.com/Forgeplane-io/vaultsmith/commit/f0af3ff3e1ab3ce30be39d85b9c5c356b41c6233))
* **frontend:** carry dictionary classification ([2d0f40b](https://github.com/Forgeplane-io/vaultsmith/commit/2d0f40b2f7c7ae98650b3478eb7cfb90e1fc4303))
* **frontend:** centralize module mock methods ([0d9a7c6](https://github.com/Forgeplane-io/vaultsmith/commit/0d9a7c626af3315e2c189bbd98b9e6e159b6700d))
* **frontend:** consolidate active view state ([2ac817f](https://github.com/Forgeplane-io/vaultsmith/commit/2ac817f1b93808be444e0641f83c3ca8c2a2f501))
* **httpapi:** share strict request decoding ([600b3e1](https://github.com/Forgeplane-io/vaultsmith/commit/600b3e101fa008f630c7efc0da3cf0904f82861e))
* **vaultservice:** share attestation readiness checks ([0b80eb0](https://github.com/Forgeplane-io/vaultsmith/commit/0b80eb0f9f7d637b490f3b64ded1e6effc336f82))

## [0.7.0](https://github.com/Forgeplane-io/vaultsmith/compare/v0.6.0...v0.7.0) (2026-08-24)


### Features

* **generate:** add MCP tools and operator UI ([62bf648](https://github.com/Forgeplane-io/vaultsmith/commit/62bf64887f0b97e878f2e5b24474c3933a32ee27))
* **generate:** add private material generator core ([bfaceb8](https://github.com/Forgeplane-io/vaultsmith/commit/bfaceb8566c8221515736df3e6dfdcd7cce9098f))
* **generate:** add sealed generation service and API ([206714b](https://github.com/Forgeplane-io/vaultsmith/commit/206714b4f5d1ad5876b34a3829410684dfc31e7a))


### Bug Fixes

* **attestation:** qualify Helm and operations ([21fe4e4](https://github.com/Forgeplane-io/vaultsmith/commit/21fe4e45b8cbb45e15d08b5b39258b89d3b76ae4))
* **config:** remove duplicate MCPGODEBUG startup check ([7b416db](https://github.com/Forgeplane-io/vaultsmith/commit/7b416dba0abe0a27ed1cd5fc112c61186bd53a47))
* **ui:** keep generate settings compact ([bf03d98](https://github.com/Forgeplane-io/vaultsmith/commit/bf03d98a82c71d073dbcb8f0ac58cf539488c417))
* **ui:** sync embedded frontend entrypoint ([b1c887a](https://github.com/Forgeplane-io/vaultsmith/commit/b1c887a3630615673d155696f5708abb850b773c))

## [0.6.0](https://github.com/Forgeplane-io/vaultsmith/compare/v0.5.0...v0.6.0) (2026-08-15)


### Features

* **attestation:** add keyring lifecycle ([43b1b85](https://github.com/Forgeplane-io/vaultsmith/commit/43b1b85335adc0b877d80f702631d282dea5bf06))
* **attestation:** add MCP and bundled UI integration ([22907db](https://github.com/Forgeplane-io/vaultsmith/commit/22907db1086b9fe700890e71c1be158c403129db))
* **attestation:** add REST service integration ([82ac6c6](https://github.com/Forgeplane-io/vaultsmith/commit/82ac6c60986e85e7d7422ecb204c482b0a699726))
* **attestation:** add rotation attestation core ([8719f8d](https://github.com/Forgeplane-io/vaultsmith/commit/8719f8d59bcc10bd8a3d82c0849400026f9faf8d))


### Bug Fixes

* **attestation:** restrict signing to v1 ([d98c770](https://github.com/Forgeplane-io/vaultsmith/commit/d98c770bd9ccb406dbc98976bf0768862c7f7e8e))
* **attestation:** use fully specified Ed25519 alg ([4305c2e](https://github.com/Forgeplane-io/vaultsmith/commit/4305c2e519ef53c21dd7c1ebc4138ee9ef149f7b))
* **ui:** refresh embedded frontend entrypoint ([c9cbc06](https://github.com/Forgeplane-io/vaultsmith/commit/c9cbc065579469771999310b88cbe25ce34884cd))
* **ui:** sync embedded frontend entrypoint ([bfc828c](https://github.com/Forgeplane-io/vaultsmith/commit/bfc828cb19ee3ad8e4eb9573458d288f969021a5))
* **ui:** unify Verify navigation ([cd81943](https://github.com/Forgeplane-io/vaultsmith/commit/cd819437b0176164767cecf6243df803523f6631))

## [0.5.0](https://github.com/Forgeplane-io/vaultsmith/compare/v0.4.0...v0.5.0) (2026-08-14)


## Installation and Upgrading

- The bundled UI now uses the canonical REST API. Older clients can continue to use `POST /api/v1/operations`.
- Native deployments need OIDC, a public URL, CSRF, profile, policy, and Redis settings. See the deployment guide.
- MCP is off by default.

### Features

* **api:** add contract foundation ([3ff6709](https://github.com/Forgeplane-io/vaultsmith/commit/3ff670935092d98321bffe353c245d90c15cccb4))
* **api:** extract shared vault service ([95ca7c0](https://github.com/Forgeplane-io/vaultsmith/commit/95ca7c01313b23376b689a1cbace7ca5a904b2f3))
* **api:** ship server bridge ([9666ce3](https://github.com/Forgeplane-io/vaultsmith/commit/9666ce3e50cdc5650abda679fafec9ed7c14981e))
* **ui:** use canonical REST operation endpoints ([02685af](https://github.com/Forgeplane-io/vaultsmith/commit/02685afaee23a5f6b92890327f99c27fbf90ba9c))


### Bug Fixes

* **api:** address sequence 3 review blockers ([d98ad60](https://github.com/Forgeplane-io/vaultsmith/commit/d98ad601b2084b87a20ae8c6e1bfbe721535731b))
* **api:** close authentication boundary blockers ([ba174a1](https://github.com/Forgeplane-io/vaultsmith/commit/ba174a19852dde104ba3ce761bbb1b22567efdc7))
* **api:** close remaining review blockers ([4091764](https://github.com/Forgeplane-io/vaultsmith/commit/4091764fa22f5497e723115b593c6568e28026c6))
* **api:** preserve MCP extension metadata ([65b1d2f](https://github.com/Forgeplane-io/vaultsmith/commit/65b1d2fd19d2e8a1c683566874d198da43b12a19))
* **api:** reject malformed origin and endpoint URLs ([042d053](https://github.com/Forgeplane-io/vaultsmith/commit/042d053ebd115c044719362257d21e54b8b16fc7))
* **api:** update vulnerable generator dependency ([776f656](https://github.com/Forgeplane-io/vaultsmith/commit/776f65634ffa77acc487e489c9a712dab786dab2))
* **authn:** isolate JWKS refresh from caller cancellation ([a212bab](https://github.com/Forgeplane-io/vaultsmith/commit/a212bab8a07a7421d8b9eb2c294275e7546f26f5))
* **authn:** retain JWKS unknown-kid throttle ([ba335d3](https://github.com/Forgeplane-io/vaultsmith/commit/ba335d3925190e292153da23daa2fd3d6f632a7e))
* **ci:** harden release bootstrap ([0240d2d](https://github.com/Forgeplane-io/vaultsmith/commit/0240d2db13031178befa316de7b659c5602b002d))
* **ci:** retry GoReleaser bootstrap ([0006bab](https://github.com/Forgeplane-io/vaultsmith/commit/0006bab5a9c167d826153ee27fe01900062b9852))
* **ci:** verify active rollout pods ([61137f0](https://github.com/Forgeplane-io/vaultsmith/commit/61137f0303047483d080a0bd69eb4a943aded32f))
* **ci:** verify release archive members ([02a6ff0](https://github.com/Forgeplane-io/vaultsmith/commit/02a6ff0b4876ae954588bb2a161263c2d3d0072c))
* **ui:** update embedded frontend entrypoint ([022e3c0](https://github.com/Forgeplane-io/vaultsmith/commit/022e3c01ae5e819bd66ef3f597e0eaf5f213f50b))

## [0.4.0](https://github.com/Forgeplane-io/vaultsmith/compare/v0.3.1...v0.4.0) (2026-08-10)


### Features

* **chart:** bundle official Valkey ([8aa4fdb](https://github.com/Forgeplane-io/vaultsmith/commit/8aa4fdb3f525d4481542ca3ef435ff815e42e9bf))


### Bug Fixes

* **chart:** close Valkey storage and ACL contracts ([167b83a](https://github.com/Forgeplane-io/vaultsmith/commit/167b83a69c97c6fd3519dee068a4ae1312b61db1))
* **chart:** harden Valkey rollout and release docs ([0e30103](https://github.com/Forgeplane-io/vaultsmith/commit/0e30103275d9ae021df730032c247062190c8200))
* **ui:** address workbench review feedback ([43f4d21](https://github.com/Forgeplane-io/vaultsmith/commit/43f4d21d547bdfddccd2f4b8611274f0172c2d5c))
* **ui:** tighten workbench spacing ([382391f](https://github.com/Forgeplane-io/vaultsmith/commit/382391fd413fca659154dfe27ae86c361368c23b))


### Refactoring

* **ui:** align Vaultsmith workbench layout ([f163aae](https://github.com/Forgeplane-io/vaultsmith/commit/f163aaedc3425fd71e7e2a2993266304e17e9cf6))

## [0.3.1](https://github.com/Forgeplane-io/vaultsmith/compare/v0.3.0...v0.3.1) (2026-08-10)


### Bug Fixes

* **auth:** bound sign-out and clear sensitive state ([5fc4c14](https://github.com/Forgeplane-io/vaultsmith/commit/5fc4c144bb2ae1747769a5091fef96329d7dffc9))

## [0.3.0](https://github.com/Forgeplane-io/vaultsmith/compare/v0.2.1...v0.3.0) (2026-08-10)


### Features

* **ui:** add Vault ID environment selection ([0e45fb5](https://github.com/Forgeplane-io/vaultsmith/commit/0e45fb55dad38e80bec6de78d6df59b77b25843e))

## [0.2.1](https://github.com/Forgeplane-io/vaultsmith/compare/v0.2.0...v0.2.1) (2026-08-09)


### Bug Fixes

* harden bootstrap readiness handling ([02137c4](https://github.com/Forgeplane-io/vaultsmith/commit/02137c4a7223e7e5d215d8784c2f7e5d14565d96))

## [0.2.0](https://github.com/Forgeplane-io/vaultsmith/compare/v0.1.1...v0.2.0) (2026-08-09)


### Features

* **auth:** add native OIDC authentication ([66a1a64](https://github.com/Forgeplane-io/vaultsmith/commit/66a1a643a3bcdebb75dfd3372290019d48f150e5))
* **authz:** add permission-aware workbench ([8b00253](https://github.com/Forgeplane-io/vaultsmith/commit/8b002538d285292fda883341128cf3dfe6acc17d))


### Bug Fixes

* **auth:** close security review gaps ([a81a6fb](https://github.com/Forgeplane-io/vaultsmith/commit/a81a6fbb0b10959b261ff89b6e094bb099789fc4))
* **auth:** close session and OIDC security gaps ([46fa987](https://github.com/Forgeplane-io/vaultsmith/commit/46fa987b98cfd913221e192ec7f74fc67512fa01))
* **auth:** harden session fencing and deployment validation ([94431e7](https://github.com/Forgeplane-io/vaultsmith/commit/94431e7be4409982497100965da7ec0b0e87177b))
* **auth:** skip CSRF in off mode ([f398119](https://github.com/Forgeplane-io/vaultsmith/commit/f398119a918cf47278bbcacd804a22602874305e))
* harden chart CI and network policy rendering ([4877140](https://github.com/Forgeplane-io/vaultsmith/commit/48771408dced49981ad347f7c8aaba3bd37da55b))


### Refactoring

* **authn:** simplify session lock bookkeeping ([7ae5c20](https://github.com/Forgeplane-io/vaultsmith/commit/7ae5c202ba1a97fd8d3b93516a6ea2d540f26e0e))
* **auth:** reduce duplicate auth setup ([12b326d](https://github.com/Forgeplane-io/vaultsmith/commit/12b326d2d7459a3cb135e9476f8ab871a72de9e7))
* **auth:** reduce native auth surface ([eeddf27](https://github.com/Forgeplane-io/vaultsmith/commit/eeddf277e5aed24483cddcd139c4e18e57a21cce))
* **auth:** reduce native authentication surface ([475274a](https://github.com/Forgeplane-io/vaultsmith/commit/475274a1e4bb9c3d60f8439388ed853fcd8ddf82))
* **auth:** remove redundant native auth paths ([93a0b90](https://github.com/Forgeplane-io/vaultsmith/commit/93a0b90666379d00db53acffb4bab07de60fab5d))
* **auth:** simplify native auth branches ([b69fe94](https://github.com/Forgeplane-io/vaultsmith/commit/b69fe94e81ced86c710ec6b850ebc8b31d170ea9))
* **auth:** simplify native auth verification ([09bd590](https://github.com/Forgeplane-io/vaultsmith/commit/09bd59099986ff1be35e9c99ea45996c2a687c86))
* **config:** remove redundant auth loader wrapper ([427bc11](https://github.com/Forgeplane-io/vaultsmith/commit/427bc113ac6b7c0cf05f9cd780b42681d4f2feef))
* **httpapi:** remove dead constructor wrapper ([a094eee](https://github.com/Forgeplane-io/vaultsmith/commit/a094eee659e77184b85a9176facbe8259c7c1c63))
* **web:** remove dead API helpers ([98b5e68](https://github.com/Forgeplane-io/vaultsmith/commit/98b5e6850d13ff5eef9c35c0348ac920fcef55de))
* **web:** remove no-op scaffold test ([b3c2154](https://github.com/Forgeplane-io/vaultsmith/commit/b3c2154e1b25badcc5dad893b7ceb25a0d830fe9))

## [0.1.1](https://github.com/Forgeplane-io/vaultsmith/compare/v0.1.0...v0.1.1) (2026-08-05)


### Bug Fixes

* **chart:** make NetworkPolicy opt-in by default ([ae3fb57](https://github.com/Forgeplane-io/vaultsmith/commit/ae3fb57c63570086c4550cbffebbffc10d91302e))

## 0.1.0 (2026-08-04)


### Features

* polish Vaultsmith UI and add logo ([1aef905](https://github.com/Forgeplane-io/vaultsmith/commit/1aef9056c89b408eb4219cbda87f82776a5ed3f4))
* polish Vaultsmith UI and add logo ([c0e30bf](https://github.com/Forgeplane-io/vaultsmith/commit/c0e30bfa6c66ad1412ae0df17ad0413aae781634))
* **release:** prepare Vaultsmith public release ([31537c5](https://github.com/Forgeplane-io/vaultsmith/commit/31537c55c680bc4f53d5a0eda67cf3cd3b73e388))
* sync upstream paste and deployment hardening ([5f32c0d](https://github.com/Forgeplane-io/vaultsmith/commit/5f32c0d7e00e6320dd0eeb67efa918d42eed2082))


### Bug Fixes

* harden cancellation and release CI ([ba3e43e](https://github.com/Forgeplane-io/vaultsmith/commit/ba3e43e0ea32cef76d24f0273ad2606cdc1a952c))

## [Unreleased]

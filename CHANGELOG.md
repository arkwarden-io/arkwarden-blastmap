# Changelog

## [0.2.2](https://github.com/arkwarden-io/arkwarden-blastmap/compare/v0.2.1...v0.2.2) (2026-12-13)


### Features

* **action:** show the findings gate in the comment ([#29](https://github.com/arkwarden-io/arkwarden-blastmap/issues/29)) ([8c66691](https://github.com/arkwarden-io/arkwarden-blastmap/commit/8c6669135f81de998f4276a030c157bf56c660a2b389433ad9deb8e86bc727e8))
* **engine:** read ArkWarden SARIF and MegaLinter SARIF ([#27](https://github.com/arkwarden-io/arkwarden-blastmap/issues/27)) ([281b3aa](https://github.com/arkwarden-io/arkwarden-blastmap/commit/281b3aac1d41c07649fb022b3e9fa78ded7cd107ae6461588b534d50a9b5fc19))

## [0.2.1](https://github.com/arkwarden-io/arkwarden-blastmap/compare/v0.2.0...v0.2.1) (2026-12-13)


### Bug Fixes

* **engine:** close the paired-check fail-on bypass and fit odd SARIF to bounds ([#26](https://github.com/arkwarden-io/arkwarden-blastmap/issues/26)) ([8c1550c](https://github.com/arkwarden-io/arkwarden-blastmap/commit/8c1550cb1feb8853ebaee4bdff7f72b094b88198220e45ef570667fcf37c11da))


### Documentation

* describe how the Action picks its base run ([#24](https://github.com/arkwarden-io/arkwarden-blastmap/issues/24)) ([a16e8be](https://github.com/arkwarden-io/arkwarden-blastmap/commit/a16e8bedf477672e817022de98f6011c20a37763ac80685cd092f7beae27d4fd))
* pin the README's Action example to v0.2.0 ([#22](https://github.com/arkwarden-io/arkwarden-blastmap/issues/22)) ([c00cc47](https://github.com/arkwarden-io/arkwarden-blastmap/commit/c00cc47721a7d5854f44e7a4d1a7f0b3d2138389a4720e3ca2ab963b36e978f4))

## [0.2.0](https://github.com/arkwarden-io/arkwarden-blastmap/compare/v0.1.2...v0.2.0) (2026-12-12)


### ⚠ BREAKING CHANGES

* **engine:** version the formats as v2 with stable finding fingerprints ([#17](https://github.com/arkwarden-io/arkwarden-blastmap/issues/17))

### Features

* **engine:** version the formats as v2 with stable finding fingerprints ([#17](https://github.com/arkwarden-io/arkwarden-blastmap/issues/17)) ([9970a28](https://github.com/arkwarden-io/arkwarden-blastmap/commit/9970a28a7e40e09b74295d09fdf7edfa646f64cb77fae646cc5bde1592201232))
* **viewer:** harden and polish the map viewer ([#18](https://github.com/arkwarden-io/arkwarden-blastmap/issues/18)) ([0514550](https://github.com/arkwarden-io/arkwarden-blastmap/commit/0514550dc962b4dcf0f71cdd02d230fcf5fb888495aedd5baeaf225786fed672))


### Bug Fixes

* **action:** fail the run when the SARIF search hits its file cap ([#21](https://github.com/arkwarden-io/arkwarden-blastmap/issues/21)) ([17c5b48](https://github.com/arkwarden-io/arkwarden-blastmap/commit/17c5b48356a5a7325460d51eaeae9a4552b2af134c6ee648f433a7f73eb66fb2))
* harden glob matching, Terraform scanning and the Action's file and network handling ([#20](https://github.com/arkwarden-io/arkwarden-blastmap/issues/20)) ([adb1677](https://github.com/arkwarden-io/arkwarden-blastmap/commit/adb1677a75c8fac8b2e5885a2b073833b907216045cea5257789259b965650de))

## [0.1.2](https://github.com/arkwarden-io/arkwarden-blastmap/compare/v0.1.1...v0.1.2) (2026-12-12)


### Features

* **action:** add a GitHub Action that compares a pull request's findings ([#14](https://github.com/arkwarden-io/arkwarden-blastmap/issues/14)) ([47454d4](https://github.com/arkwarden-io/arkwarden-blastmap/commit/47454d497a3b2715b3656d98cb15fb9e3080998249794ea47ac17c79fb0518b3))
* **cli:** generate the architecture file with arch-from ([#13](https://github.com/arkwarden-io/arkwarden-blastmap/issues/13)) ([7f1a58d](https://github.com/arkwarden-io/arkwarden-blastmap/commit/7f1a58d38b230ca7a5fc99e5b84ce3e819aa4071c609774135b7f19a49673826))

## [0.1.1](https://github.com/arkwarden-io/arkwarden-blastmap/compare/v0.1.0...v0.1.1) (2026-12-12)


### Features

* blastmap engine, viewer and CLI in TypeScript ([072188f](https://github.com/arkwarden-io/arkwarden-blastmap/commit/072188f75cbfeabc7a5f041b0cecb3f44314627aa8269fc84117f823cf312d05))


### Documentation

* name the arkwarden-blastmap command in the example subtitle ([#2](https://github.com/arkwarden-io/arkwarden-blastmap/issues/2)) ([38f3cce](https://github.com/arkwarden-io/arkwarden-blastmap/commit/38f3cce628042fe43a591d04b5a53aaf4a3dca586ab42954a29a08006686ca05))


### Build & Dependencies

* **engine:** build the engine to ESM and declarations ([#4](https://github.com/arkwarden-io/arkwarden-blastmap/issues/4)) ([ddd95e1](https://github.com/arkwarden-io/arkwarden-blastmap/commit/ddd95e1274ae6dbc419161c10df66a59f574c9deccbd844c1603246e53d7d152))

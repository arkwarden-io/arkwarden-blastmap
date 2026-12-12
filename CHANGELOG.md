# Changelog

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

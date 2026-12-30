# Changelog

## [0.2.11](https://github.com/arkwarden-io/arkwarden-blastmap/compare/v0.2.10...v0.2.11) (2026-12-30)


### Bug Fixes

* read the source folder from the base branch and refuse output through links ([#33](https://github.com/arkwarden-io/arkwarden-blastmap/issues/33)) ([a23716c](https://github.com/arkwarden-io/arkwarden-blastmap/commit/a23716c3a7ada869c0703cbf8bead9f73b0d6c11a9bde55b2541a86532a60712))
* retry uploads when Cloud is busy and write to any open descriptor ([#34](https://github.com/arkwarden-io/arkwarden-blastmap/issues/34)) ([65951fa](https://github.com/arkwarden-io/arkwarden-blastmap/commit/65951fa503024941930e9736220ef28d8b1eee6e63d8585c4c67d6f0a43755f5))


### Documentation

* keep the full SARIF out of public artifacts in the Scan recipe ([#32](https://github.com/arkwarden-io/arkwarden-blastmap/issues/32)) ([515aecd](https://github.com/arkwarden-io/arkwarden-blastmap/commit/515aecd3b040d0590cc34c3585626c58c1cb816debb021c8e38389884fcc607c))


### Build & Dependencies

* **deps-dev:** bump the npm-minor-patch group with 5 updates ([#26](https://github.com/arkwarden-io/arkwarden-blastmap/issues/26)) ([15e4de7](https://github.com/arkwarden-io/arkwarden-blastmap/commit/15e4de7ffae6973414c10ab3f591db0e422c1b565d0f237df4455079b5f68db7))
* **deps-dev:** move minimatch to 11.0.31, past its security advisory ([#35](https://github.com/arkwarden-io/arkwarden-blastmap/issues/35)) ([668d4f1](https://github.com/arkwarden-io/arkwarden-blastmap/commit/668d4f14dfd9f89b6a09b14836bfb2661faee2e11c65ec00cb1c403e3c2671a9))

## [0.2.10](https://github.com/arkwarden-io/arkwarden-blastmap/compare/v0.2.9...v0.2.10) (2026-12-28)


### Features

* **action:** make the upload to ArkWarden Cloud opt-in ([#21](https://github.com/arkwarden-io/arkwarden-blastmap/issues/21)) ([bec71a6](https://github.com/arkwarden-io/arkwarden-blastmap/commit/bec71a631ed403f04018115de8ae99f7cd0f691974449b9e5e4cd55f1d7d2b7e))
* **action:** name the scanner ignore files a pull request changes ([#23](https://github.com/arkwarden-io/arkwarden-blastmap/issues/23)) ([0b049d0](https://github.com/arkwarden-io/arkwarden-blastmap/commit/0b049d05ddcee2bec2c199dac84b8161f505154d6c0c732e84d5988de3c8b9da))
* **viewer:** draw the page in black and white and add a light theme ([#30](https://github.com/arkwarden-io/arkwarden-blastmap/issues/30)) ([46953e3](https://github.com/arkwarden-io/arkwarden-blastmap/commit/46953e38ce1eb65c28cf48891bb49cb9252dd21eb543ac33b185546e5f42276d))
* **viewer:** show a plan's changes on the map and in a list beside the findings ([#24](https://github.com/arkwarden-io/arkwarden-blastmap/issues/24)) ([c3631c8](https://github.com/arkwarden-io/arkwarden-blastmap/commit/c3631c8527eaf81e90daff3f568b6f0fb7c7f4875a72f008fba7bc7ffa6fd0fe))


### Documentation

* fail a pull request in the Blastmap workflow when Scan could not cover everything ([#25](https://github.com/arkwarden-io/arkwarden-blastmap/issues/25)) ([28df2df](https://github.com/arkwarden-io/arkwarden-blastmap/commit/28df2dfbaa142aacf897ad7c521a9d4db28a5520dda474706fa2f8d494da0f21))
* show the black and white logo in the README and make the Marketplace badge black ([#29](https://github.com/arkwarden-io/arkwarden-blastmap/issues/29)) ([eb37c26](https://github.com/arkwarden-io/arkwarden-blastmap/commit/eb37c268aedccac7ed8f28a8c0be89e3287d303e87d0332c718ba82d638bb1ab))

## [0.2.9](https://github.com/arkwarden-io/arkwarden-blastmap/compare/v0.2.8...v0.2.9) (2026-12-22)


### Bug Fixes

* **engine:** bind an address two components list to the one whose paths match, and warn ([#18](https://github.com/arkwarden-io/arkwarden-blastmap/issues/18)) ([787583e](https://github.com/arkwarden-io/arkwarden-blastmap/commit/787583ef56f308904914f5005017433f90d0c32f3e8ced930b382db529080a02))

## [0.2.8](https://github.com/arkwarden-io/arkwarden-blastmap/compare/v0.2.7...v0.2.8) (2026-12-16)


### Bug Fixes

* **action:** fail closed on shadowed and self-suppressed findings and on an inconclusive gate ([#15](https://github.com/arkwarden-io/arkwarden-blastmap/issues/15)) ([291ba71](https://github.com/arkwarden-io/arkwarden-blastmap/commit/291ba71239bdf128890496263070c64629ace22cf6ff170e5d9854b99ec9c1ef))

## [0.2.7](https://github.com/arkwarden-io/arkwarden-blastmap/compare/v0.2.6...v0.2.7) (2026-12-15)


### Bug Fixes

* **action:** name ArkWarden as the Action's author and keep the README's release versions current ([#13](https://github.com/arkwarden-io/arkwarden-blastmap/issues/13)) ([ef80a9c](https://github.com/arkwarden-io/arkwarden-blastmap/commit/ef80a9c86e80b7d8470595027380af4db2ab354f59371986d6eeaab9412e7a52))

## [0.2.6](https://github.com/arkwarden-io/arkwarden-blastmap/compare/v0.2.5...v0.2.6) (2026-12-15)


### Bug Fixes

* **action:** shorten the description to fit the GitHub Marketplace limit of 125 characters ([#11](https://github.com/arkwarden-io/arkwarden-blastmap/issues/11)) ([022d140](https://github.com/arkwarden-io/arkwarden-blastmap/commit/022d140f4495d539a1d191057f4b183bc12358215c93b12b2e3affdf0a077b5f))

## [0.2.5](https://github.com/arkwarden-io/arkwarden-blastmap/compare/v0.2.4...v0.2.5) (2026-12-15)


### Documentation

* pin the README to v0.2.4 and use it in the plan recipe ([#9](https://github.com/arkwarden-io/arkwarden-blastmap/issues/9)) ([02495aa](https://github.com/arkwarden-io/arkwarden-blastmap/commit/02495aa1d0cb49bb8255504ddecda4dd63d6be5867e0b2c50f7979de3ba42cf7))

## [0.2.4](https://github.com/arkwarden-io/arkwarden-blastmap/compare/v0.2.3...v0.2.4) (2026-12-15)


### Features

* **action:** show what a Terraform plan changes in the comment and job summary ([#7](https://github.com/arkwarden-io/arkwarden-blastmap/issues/7)) ([d9e9324](https://github.com/arkwarden-io/arkwarden-blastmap/commit/d9e9324425bbf4157c660c0518b555c88e55a57e2fcb72e707056dd2de27af6f))
* **cli:** add plan-digest and import --plan for Terraform plan impact ([#6](https://github.com/arkwarden-io/arkwarden-blastmap/issues/6)) ([0d83c48](https://github.com/arkwarden-io/arkwarden-blastmap/commit/0d83c4804a14c375acd294672dc882d5bc6f47752558ef9e9654af9144d3eb4b))


### Bug Fixes

* **engine:** judge plan openings by whole rule and flag cut plan values ([#8](https://github.com/arkwarden-io/arkwarden-blastmap/issues/8)) ([01534c2](https://github.com/arkwarden-io/arkwarden-blastmap/commit/01534c280bc7ad72fa38493b34ae667a604a61d90df2d07e3010917484f62d7e))


### Documentation

* pin the README examples to v0.2.3, the first release with the Action at the repository root ([#3](https://github.com/arkwarden-io/arkwarden-blastmap/issues/3)) ([1d2d7c9](https://github.com/arkwarden-io/arkwarden-blastmap/commit/1d2d7c9bfa0d79dc8b6c610b2a809bc044b35991fa2d5e02729d6a0b2b7121d6))
* split the README recipe into a scan job and a map job, pin Scan v0.1.1, and keep push runs green ([#5](https://github.com/arkwarden-io/arkwarden-blastmap/issues/5)) ([9a38ffe](https://github.com/arkwarden-io/arkwarden-blastmap/commit/9a38ffe98027d38024c16e96b14dcf678fca6bbc6a1f3984fffae4b861fa64ad))

## [0.2.3](https://github.com/arkwarden-io/arkwarden-blastmap/compare/v0.2.2...v0.2.3) (2026-12-14)


### Features

* **action:** move the Action to the repository root so it can be listed on the Marketplace ([#2](https://github.com/arkwarden-io/arkwarden-blastmap/issues/2)) ([09427ae](https://github.com/arkwarden-io/arkwarden-blastmap/commit/09427aed5cdf58323e194160ae8b4108a4eb55f230a18ed8c21b5d2a794edf34))
* **action:** upload the blast document to ArkWarden Cloud ([#40](https://github.com/arkwarden-io/arkwarden-blastmap/issues/40)) ([abd724b](https://github.com/arkwarden-io/arkwarden-blastmap/commit/abd724b96d5f41a256bb9ae6ab9807b5873e86b11a7a261f5ea1bd862ecde040))


### Bug Fixes

* **action:** fail fail-on explicitly when there is no base ([#33](https://github.com/arkwarden-io/arkwarden-blastmap/issues/33)) ([f7d4a37](https://github.com/arkwarden-io/arkwarden-blastmap/commit/f7d4a37a75338df51b035e51c1daba7da082933e81bd4f93439d7c32a2ebc172))
* **action:** judge pull requests with the base branch's accept and severity ([#31](https://github.com/arkwarden-io/arkwarden-blastmap/issues/31)) ([f7dd828](https://github.com/arkwarden-io/arkwarden-blastmap/commit/f7dd82870783978f086897e10d439e9418ca9c78fff3e81119a48bf2cd15ffeb))
* **action:** save a redacted base document on public repositories ([#34](https://github.com/arkwarden-io/arkwarden-blastmap/issues/34)) ([26a9a0e](https://github.com/arkwarden-io/arkwarden-blastmap/commit/26a9a0eeeea2cfaa25f631ad6cbb41e53aeea0b14e938955420132858fd8fc97))
* **ci:** exempt the owner from the CLA by account id, not login ([#37](https://github.com/arkwarden-io/arkwarden-blastmap/issues/37)) ([691c390](https://github.com/arkwarden-io/arkwarden-blastmap/commit/691c39068e817d4023ac68ed7cec34de3785215f2c0b2c278bc9610cfba4c7f5))
* **engine:** bound the work a pull request can ask of the importer ([#38](https://github.com/arkwarden-io/arkwarden-blastmap/issues/38)) ([ca33737](https://github.com/arkwarden-io/arkwarden-blastmap/commit/ca3373776cd2c4a5d52c63e83c38752426bd5b7f9e52a04c369a8338eb492dc0))
* **engine:** leave out SARIF results that are not open findings ([#39](https://github.com/arkwarden-io/arkwarden-blastmap/issues/39)) ([dff7923](https://github.com/arkwarden-io/arkwarden-blastmap/commit/dff7923ccf5f78f7db88a865041b71f06aea4208cd922a9db3fbfd381be1d7af))
* **engine:** stop drawing a plain HTTP listener as internet exposure ([#35](https://github.com/arkwarden-io/arkwarden-blastmap/issues/35)) ([d3601e9](https://github.com/arkwarden-io/arkwarden-blastmap/commit/d3601e9bb0dfc841464d8e42d306bf46ae53673f49209306c421ad1dd87c10ee))
* **engine:** tell apart findings that share a rule, file and line ([#32](https://github.com/arkwarden-io/arkwarden-blastmap/issues/32)) ([e2cd255](https://github.com/arkwarden-io/arkwarden-blastmap/commit/e2cd255e628b356e0a9690a949ce43099dfad4264ba92040ddcb963ca1fd1957))


### Documentation

* **readme:** pin the recipes to Blastmap v0.2.2 and say Scan is not released ([#36](https://github.com/arkwarden-io/arkwarden-blastmap/issues/36)) ([51d0c8d](https://github.com/arkwarden-io/arkwarden-blastmap/commit/51d0c8d0c39c55ea0a8bbd09b7d75ff2e405bf389a4d5942d9d31c24a4734efc))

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

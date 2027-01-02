# Publishing

Pull requests and pushes to `main` run the checks: Dart formatting, analysis
and tests, a pub.dev dry run, and Android and iOS builds with their unit tests.
SonarCloud's GitHub app scans them too. None of these publish.

The checks use the dependency versions in `pubspec.lock` and
`example/pubspec.lock`. After changing a dependency, run `flutter pub get` with
the Flutter version set in `publish.yml` and commit both files.

## Release a version

1. Set the new `version` in `pubspec.yaml`, rename `## Unreleased` in
   `CHANGELOG.md` to it, run `flutter pub get` in `example` to update its lock
   file, and merge that to `main`.
2. Tag the merge commit on `main` as `v<version>`, for example `v2.0.0`, and push
   the tag. Pushing a tag does not publish.
3. Open **Actions → Test and publish → Run workflow** and select the **tag**,
   not `main`. A run from `main` only runs the checks.
4. When every check has passed, the run waits. Choose **Review deployments**
   and approve `pub.dev` to publish.

A published version cannot be replaced or deleted, only retracted within seven
days.

## One-time setup

- **pub.dev**, on the package's **Admin** tab: enable publishing from GitHub
  Actions for `girija-gurung/app_fortress` with the tag pattern
  `v{{version}}`, allow `workflow_dispatch` events, and require the GitHub
  environment `pub.dev`. See
  [Automated publishing](https://dart.dev/tools/pub/automated-publishing).
- **GitHub environment**: create `pub.dev` under **Settings → Environments**
  and add required reviewers. Without reviewers the run does not wait for
  approval.
- **SonarCloud**: keep its GitHub app installed and Automatic Analysis on. A
  publish fails unless SonarCloud passed the tagged commit.
- **Copilot reviews**: turn on automatic code review in the repository's
  Copilot settings. The guidance is in `copilot-instructions.md`.

# Making a release

Installed hosts update to the newest **GitHub release** with `sudo kvm-edge update`, and `install.sh` run without a checkout installs it too. A release is a tag of the form `vMAJOR.MINOR.PATCH` (for example `v1.2.0`) on `main`, published as a GitHub release.

1. Merge what goes into the release to `main`, and check that CI passed on it: the tests on every supported release, the frontend and installer checks, and the browser tests. Locally, `python3 -m unittest discover -s tests` runs the same tests, skipping the browser ones without Playwright. If a change touched what [THREAT_MODEL.md](THREAT_MODEL.md) covers, update it.
2. Set the version in `VERSION`, without the `v`, and commit it:

   ```sh
   echo 1.2.0 > VERSION
   git commit -am "Release 1.2.0"
   ```

3. Tag that commit and publish the release:

   ```sh
   git tag -a v1.2.0 -m "KVM Edge 1.2.0"
   git push origin main v1.2.0
   gh release create v1.2.0 --title "KVM Edge 1.2.0" --notes "What changed, and anything to do before updating."
   ```

Versions are compared as numbers (`1.10.0` is newer than `1.9.0`), and a pre-release such as `v1.2.0-rc.1` is older than `v1.2.0`. Publishing a release as a draft keeps hosts from installing it; `kvm-edge update` installs the release GitHub marks as **Latest**.

The installer records the version from `VERSION`. Installed from a checkout that isn't exactly the tagged release, it adds the commit, as in `1.2.0+git.d03cc51`, which `kvm-edge version` shows.

Each update restarts KVM Edge's services and rolls back if they don't come up, so a release must start on a host whose state was written by the previous release: keep reading older `config.json`, `backups.json` and the agent's records, as the code already does with `upgrade()` and its defaults.

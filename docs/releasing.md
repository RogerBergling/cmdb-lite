# Releasing

Releases are built and published by GitHub Actions. A version tag is the only
manual trigger required.

## Before tagging

1. Update `project(... VERSION ...)` in `CMakeLists.txt`, the README artifact
   names, and the upgrade examples.
2. Run locally:

   ```bash
   cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DCMDB_WERROR=ON
   cmake --build build
   ctest --test-dir build --output-on-failure
   (cd server && gofmt -l . && go vet ./... && go test ./...)
   (cd agent && gofmt -l . && go vet ./... && go test ./...)
   # Optional vulnerability scan:
   (cd server && govulncheck ./...)
   (cd agent && govulncheck ./...)
   python3 packaging/embed_web.py --check
   git diff --check
   ```

3. Test migrations against the previous release. v0.8.3 does not change the
   schema; verify a v0.8.2 database opens unchanged. Also verify that a v0.7.3
   schema v14 database opens with the v15 pre-migration backup created and
   preserves inventory, diagrams, scans, authentication state, and the audit
   chain while adding first-class container/artifact tables. Retain the v0.7.0
   schema 4 to 5 migration check on a v0.6.0 database.
4. Verify all Linux packages:
   - the desktop+server package contains `cmdb`, `cmdb-server`, `cmdb-rpc`, and
     `share/cmdb-lite/web`;
   - the server-only package contains `cmdb-server`, `cmdb-rpc`, web assets,
     bundled `share/cmdb-lite/agent/` archives, the systemd unit, and the
     passphrase example, and does **not** contain the desktop `cmdb` binary or
     GTK/WebKit dependencies;
   - the agent package contains `cmdb-agent`, `cmdb-agent.service`, and the agent
     documentation, and does **not** contain server or desktop binaries.
   Verify server setup, mandatory TOTP enrollment, recovery-code generation, and
   forced password change from a fresh database. Check the package contents explicitly:

   ```bash
   dpkg-deb -c dist/*.deb | grep -E 'bin/(cmdb|cmdb-server|cmdb-rpc)|cmdb-lite/web|cmdb-lite/agent'
   rpm -qlp dist/*.rpm | grep -E 'bin/(cmdb|cmdb-server|cmdb-rpc)|cmdb-lite/web|cmdb-lite/agent'
   tar -tzf dist/*.tar.gz | grep -E 'bin/(cmdb|cmdb-server|cmdb-rpc)|cmdb-lite/web|cmdb-lite/agent'
   dpkg-deb -c dist-agent/*.deb | grep -E 'bin/cmdb-agent|systemd/system/cmdb-agent.service'
   rpm -qlp dist-agent/*.rpm | grep -E 'bin/cmdb-agent|systemd/system/cmdb-agent.service'
   ```
5. Run an end-to-end agent enrollment and report against a fresh server, and
   verify the Applications tab shows the host, current software, history, and
   the admin **Download cmdb-agent** card. Verify the listed SHA-256 values
   match the downloaded archives and that the download endpoints reject
   unauthenticated requests. Kill the `cmdb-rpc` child and verify login/API
   requests recover by restarting it and reopening the database.
6. Run the clean-Windows-VM checklist and a Linux GUI/Flatpak smoke test on the
   target distributions. Also install the agent MSI, enroll with a one-time
   token, and verify the `cmdb-agent` service and Programs and Features entry.
7. Signing and SBOMs are not required for the current rollout. Windows artifacts
   are unsigned and may trigger SmartScreen; record that expectation.
8. Commit and push `main`.
9. Wait for the normal `main` CI run to pass.

## Tag and publish

```bash
git tag -a v0.8.3 -m "cmdb-lite v0.8.3"
git push origin v0.8.3
```

The tag triggers `.github/workflows/ci.yml` for Linux, Fedora, Flatpak, and
Windows, `.github/workflows/server-image.yml` for the production server image,
and `.github/workflows/demo-image.yml` for the public demo container.
Fedora CI passes `-DCMDB_PACKAGE_VARIANT=fedora`, so its tarballs are distinct
from the Ubuntu-built tarballs. When all four jobs pass, the `release` job:

1. downloads the four platform artifacts plus the two server-only Linux
   artifacts and the three agent artifacts;
2. copies the desktop DEB/RPM/tarballs, server-only DEB/RPM/tarballs, agent
   DEB/RPM/tarballs/ZIP/MSI, Flatpak, Windows ZIP, and MSI into one asset
   directory;
3. generates `SHA256SUMS`;
4. creates a GitHub Release with generated notes.

No manual artifact assembly or `gh release create` step is required.

## Verify the release

```bash
gh release view v0.8.3
gh release download v0.8.3 --dir /tmp/cmdb-release
cd /tmp/cmdb-release
sha256sum -c SHA256SUMS
```

Windows artifacts are unsigned by the current rollout decision. Use
`SHA256SUMS` and expect a possible SmartScreen warning.

`SHA256SUMS` is generated from the release assets, but it is not itself signed.
If the GitHub release or workflow is compromised, the checksums provide no
independent trust anchor. Signing, SBOMs, and build provenance are not required
for this rollout.

## If a job fails

The release job does not run unless all platform jobs pass. Fix the commit,
delete the tag locally and remotely, then re-tag:

```bash
git tag -d v0.8.3
git push origin :refs/tags/v0.8.3
# fix, commit, push main, wait for CI
git tag -a v0.8.3 -m "cmdb-lite v0.8.3"
git push origin v0.8.3
```

Do not move a published release tag. Publish a new patch version instead.

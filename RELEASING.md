# Releasing `@skunkteam/aes-siv`

Releases are published to npm via [`.github/workflows/release.yml`](.github/workflows/release.yml) using **GitHub Actions OIDC Trusted Publishing** and **npm Staged Publishing** (`npm stage publish --provenance`), followed by manual maintainer 2FA approval. No long-lived `NPM_TOKEN` secret is stored in GitHub, and maintainers should not run `npm publish` directly from local machines.

## One-Time Setup

### GitHub Repository (`skunkteam/aes-siv`)

1. **Deployment environment (`npm`)** — Settings -> Environments -> `npm`:
   - Enable **Required reviewers** and add authorized release maintainers.
   - Under **Deployment branches and tags**, choose **Selected branches and tags** and add a tag rule matching `v*` (0 branches allowed).
2. **Tag protection (`v*`)** — Settings -> Rules -> Rulesets:
   - Create a tag ruleset targeting `refs/tags/v*` restricting tag creation, updates, and deletion to repository admins/maintainers so unreviewed commits cannot be tagged and staged with provenance.

### npmjs.com (`@skunkteam/aes-siv`)

1. **Trusted Publisher** — Package Settings -> Trusted Publisher -> **GitHub Actions**:
   - **Organization or user:** `skunkteam`
   - **Repository:** `aes-siv`
   - **Workflow filename:** `release.yml`
   - **Environment name:** `npm`
   - **Allowed actions (stage-only):** leave **Allow `npm publish`** and **Allow `npm dist-tag`** unchecked so CI can only call `npm stage publish` and every release requires interactive human 2FA approval.
2. **Maintainer accounts:** Ensure every releasing maintainer has write access on `@skunkteam/aes-siv`, 2FA enabled on npmjs.com, and `npm >= 11.15.0` (bundled with Node.js `>= 24.18.0`) locally for `npm stage` commands.

## Preparing a Release

1. Choose a strict SemVer version without `+build` metadata:
   - Stable release: `MAJOR.MINOR.PATCH` (staged under npm dist-tag `latest`)
   - Pre-release: `MAJOR.MINOR.PATCH-rc.N` or another `-<prerelease>` suffix (staged under npm dist-tag `next`)
2. Sync the version across all four manifest/lockfiles:
   - `Cargo.toml` (`[package].version`)
   - `Cargo.lock` (`cargo update --workspace --offline`)
   - `package.json` (`version`)
   - `package-lock.json` (`npm install --package-lock-only --ignore-scripts`, or update both root `version` and `packages[""].version`)
3. Run the full local verification gate (verifies `Cargo.toml` <-> `package.json` parity and enforces `--locked` Cargo builds):
   ```sh
   just check
   ```
4. Open a pull request and merge it into `master`. The release workflow rejects any release tag whose commit is not an ancestor of `origin/master`.
5. *(Optional dry-run)* Before creating a tag, run **Actions -> release -> Run workflow** (`workflow_dispatch`) on `master`. This exercises `verify` (Node 22 + tarball packing) and `verify-node24` (Node `^24.18.0`) while skipping `stage-publish`.

## Cutting a Release

1. On GitHub, open **Releases -> Draft a new release**.
2. Create a new tag `v<version>` (for example, `v2.0.0-rc.1` or `v2.0.0`) targeting `master`.
3. Set the pre-release checkbox to match the version:
   - Versions with a `-<prerelease>` suffix **must** check **Set as a pre-release** (publishes to dist-tag `next`).
   - Stable versions **must not** check **Set as a pre-release** (publishes to dist-tag `latest`).
4. Click **Publish release**.

### What `.github/workflows/release.yml` Does

1. **`verify` (Node 22, unprivileged `contents: read`):**
   - Confirms the release event ref matches `v<version>`, strict SemVer formatting, `Cargo.toml` <-> `package.json` version parity, pre-release flag consistency, and that `HEAD` is an ancestor of `origin/master`.
   - Runs `just check` with locked Cargo and npm dependencies.
   - Packs the exact 8-file release tarball once via `npm pack`, records its SHA-256 checksum, and uploads it as the `release-tarball` workflow artifact.
2. **`verify-node24` (Node `^24.18.0`, unprivileged `contents: read`):**
   - Runs `just check` in parallel on the Node 24 release runtime.
3. **`stage-publish` (Node `^24.18.0`, `environment: npm`, `permissions: { contents: read, id-token: write }`):**
   - Waits for a required reviewer to approve the `npm` GitHub Environment deployment.
   - Downloads the pre-built `release-tarball` artifact (no Rust build, `npm ci`, or `prepublishOnly` runs under `id-token: write`), verifies its SHA-256 checksum and internal `package/package.json`, and checks `npm stage` support (`npm >= 11.15.0`).
   - Runs `npm stage publish ./tmp/release/<tarball>.tgz --ignore-scripts --tag <next|latest> --provenance --access public`.
   - Writes the staged version, dist-tag, tarball SHA-256, stage ID, and approval commands to the job summary.

## Reviewing and Approving the Staged Release (2FA)

After `stage-publish` succeeds, inspect the staged package locally (requires `npm >= 11.15.0` / Node.js `>= 24.18.0`) and compare its SHA-256 against the `stage-publish` job summary:

```sh
npm stage list @skunkteam/aes-siv
npm stage view <stage-id>
npm stage download <stage-id>
shasum -a 256 skunkteam-aes-siv-*.tgz
```

If everything matches, approve with 2FA to publish live to npm (or reject to discard):

```sh
npm stage approve <stage-id>
# Or discard the staged package:
npm stage reject <stage-id>
```

You can also inspect and approve/reject staged releases from the **Staged Packages** tab on npmjs.com.

### Post-Approval Sanity Check

```sh
npm view @skunkteam/aes-siv dist-tags
npm view @skunkteam/aes-siv@<version> dist.attestations
```

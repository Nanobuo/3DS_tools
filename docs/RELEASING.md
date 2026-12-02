# Releasing

Auto-update downloads signed builds from the latest GitHub release.

## One-time setup

1. Generate the update signing key:
   ```bash
   cd app && npx tauri signer generate -w ~/.tauri/3ds-tools.key
   ```
2. Put the **public** key in `app/src-tauri/tauri.conf.json` → `plugins.updater.pubkey`.
3. Add repository secrets `TAURI_SIGNING_PRIVATE_KEY` (content of the private key file) and
   `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`.

Keep the private key safe: losing it means existing installs can no longer update.

## New release

1. Bump the version in `app/package.json` and `Cargo.toml` (`workspace.package.version`).
2. Commit, then tag and push: `git tag v0.2.0 && git push origin v0.2.0`.

The `Release` workflow builds Windows, macOS and Linux packages, the CLI, and `latest.json`
for the updater.

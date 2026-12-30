# Automated releases

Horus releases are created when the package version increases on the repository's default branch. The workflow builds and validates the wheel and source distribution once, creates a draft GitHub Release, publishes those exact artifacts to PyPI, and publishes the GitHub Release only after PyPI succeeds.

## One-time GitHub and PyPI configuration

1. In GitHub, create an environment named `pypi` under **Settings → Environments**. Restrict deployments to the repository's default branch. Do not add a PyPI API token as an environment secret.
2. In the PyPI project settings for `horus-secrets`, add a **Trusted Publisher** with:
   - Owner: the GitHub repository owner.
   - Repository: the Horus repository name.
   - Workflow: `release.yaml`.
   - Environment: `pypi`.
3. Ensure GitHub Actions is enabled for the repository and that repository rulesets permit the workflow token to create `v*` tags and releases. The release workflow grants `contents: write` only to the jobs that create and publish the GitHub Release; only the PyPI job receives `id-token: write`.

The publisher configuration must match the repository and workflow exactly. PyPI authenticates the publishing job using GitHub's OIDC identity; no long-lived PyPI token is required.

## Creating a release

1. Update `project.version` in `pyproject.toml`.
2. Update `__version__` in `src/horus/__init__.py` to the identical value.
3. Add a non-empty `## VERSION` section at the top of `CHANGELOG.md`, using the exact PEP 440 version string (for example, `## 0.7.3`).
4. Commit and merge the version and changelog changes into the default branch.

The release workflow validates that the version is a stable PEP 440 release, is greater than the version in the commit before the push, matches the package's `__version__`, has a matching changelog section, and does not have a conflicting `vVERSION` tag.

The `ci.yaml` workflow runs only when a pull request is opened or when new commits are pushed to an open pull request (`opened` and `synchronize` events). Pull requests cannot publish. Pushes that do not increase the package version do not create a release.

## Release pipeline

The workflow performs these operations in order:

1. Run tests and quality checks on Python 3.12–3.15.
2. Build the wheel and source distribution with `uv build`.
3. Check distribution metadata with Twine and smoke-test both built artifacts in isolated environments.
4. Create the annotated `vVERSION` tag and a draft GitHub Release with changelog notes, both distributions, and SHA-256 checksums.
5. Publish the exact same wheel and source distribution to PyPI using PyPI Trusted Publishing.
6. Publish the GitHub Release after PyPI upload succeeds. The tag and release are created within this same workflow run; publishing does not rely on a second tag-triggered workflow.

Build and publish run in separate jobs. GitHub Actions are referenced by their release tags rather than commit hashes. The tag-creation job uses `raven-actions/bot-details@v1.2.0` to obtain the GitHub Actions bot name and email at runtime instead of hard-coding the email address. For the default `github-actions` bot, the action documents `41898282+github-actions[bot]@users.noreply.github.com` as its email output. The build job has no publishing identity; the PyPI job downloads the already-tested artifacts and receives only the OIDC permission required for Trusted Publishing.

## Retry behavior

The version validator permits an existing `vVERSION` tag only when it points to the exact commit being released. The draft GitHub Release is updated rather than duplicated on a retry. If PyPI publication fails, the GitHub Release remains a draft. Re-run the failed workflow job after resolving the cause; do not change the version or delete the tag merely to retry the same release.

PyPI does not allow an already-published version to be overwritten. A release that has already reached PyPI must not be republished as a new build under the same version.

## Dependency updates

Run `uv lock` and commit the generated `uv.lock` whenever project or development dependencies change. This source bundle does not include a generated lockfile because the package index was unreachable while preparing it; until a lockfile is committed, CI and release jobs resolve the declared ranges with `uv sync --extra dev`. After committing `uv.lock`, change those workflow commands to `uv sync --locked --extra dev` to enforce reproducible dependency resolution.

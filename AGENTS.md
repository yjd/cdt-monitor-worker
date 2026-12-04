# Repository Conventions for AI & Developers

## Version File (`static/version.json`)
- The frontend reads the displayed version directly from `static/version.json` (format: `{"version": "<git-tag> <YYYY-MM-DD HH:MM:SS>"}`).
- **Rule**: Whenever you define a new version/tag, commit changes, or sync/push to the Git repository:
  1. Ensure Git hooks are enabled: `git config core.hooksPath .githooks`
  2. Update `static/version.json` so its `"version"` matches `<git describe --tags --always> <git log -1 --format="%cd" --date=format:"%Y-%m-%d %H:%M:%S">` before pushing/tagging.

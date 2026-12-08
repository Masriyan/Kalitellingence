# Contributing to Kalitelligence

Thank you for your interest in contributing to Kalitelligence! This document provides guidelines and instructions for contributing to the project.

## 📋 Table of Contents

- [Code of Conduct](#code-of-conduct)
- [How Can I Contribute?](#how-can-i-contribute)
- [Development Setup](#development-setup)
- [Pull Request Process](#pull-request-process)
- [Coding Standards](#coding-standards)
- [Testing](#testing)
- [Documentation](#documentation)
- [Community](#community)

## Code of Conduct

This project and everyone participating in it is governed by our [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you are expected to uphold this code. Please report unacceptable behavior to the project maintainers.

## How Can I Contribute?

### Reporting Bugs

Before creating bug reports, please check the existing issues as you might find out that you don't need to create one. When you are creating a bug report, please include as many details as possible:

* **Use a clear and descriptive title**
* **Describe the exact steps to reproduce the problem**
* **Provide specific examples to demonstrate the steps**
* **Describe the behavior you observed and what behavior you expected**
* **Include screenshots if possible**
* **Include system information** (Kali version, Python version, etc.)

**Bug Report Template:**

```markdown
**Description:**
A clear and concise description of what the bug is.

**To Reproduce:**
Steps to reproduce the behavior:
1. Run command '...'
2. With options '....'
3. See error

**Expected behavior:**
A clear and concise description of what you expected to happen.

**Screenshots:**
If applicable, add screenshots to help explain your problem.

**System Information:**
- Kali Version: [e.g., 2024.3]
- Python Version: [e.g., 3.11.6]
- Script Version: [e.g., 2.0]

**Additional context:**
Add any other context about the problem here.
```

### Suggesting Enhancements

Enhancement suggestions are tracked as GitHub issues. When creating an enhancement suggestion, please include:

* **Use a clear and descriptive title**
* **Provide a detailed description of the suggested enhancement**
* **Explain why this enhancement would be useful**
* **List some examples of how this enhancement would be used**
* **Mention any similar features in other tools**

### Your First Code Contribution

Unsure where to begin contributing? You can start by looking through these `good first issue` and `help wanted` issues:

* **Good first issues** - Issues that should only require a few lines of code
* **Help wanted issues** - Issues that are more involved but still approachable

### Pull Requests

The process described here has several goals:

- Maintain project quality
- Fix problems that are important to users
- Engage the community in working toward the best possible product
- Enable a sustainable system for maintainers to review contributions

## Development Setup

### Prerequisites

- Any supported Linux (Kali, Debian, Ubuntu, Fedora, Arch, openSUSE) — static
  work (`bash -n`, `shellcheck`, `./verify-local.sh`) needs no root and runs anywhere
- Root access only for install testing (disposable VM/container)
- Git, Bash 5.x+, Python 3.9+

### Fork & Clone

1. Fork the repository on GitHub
2. Clone your fork locally:
   ```bash
   git clone https://github.com/YOUR_USERNAME/Kalitellingence.git
   cd Kalitellingence
   ```
3. Add the upstream remote:
   ```bash
   git remote add upstream https://github.com/Masriyan/Kalitellingence.git
   ```
4. Create a branch for your work:
   ```bash
   git checkout -b feat/your-feature-name
   ```

### Before opening a PR (required)

```bash
./verify-local.sh          # bash -n + shellcheck + embedded-python compile + dry-run matrix
```

All checks must pass. The harness extracts every heredoc-generated helper and
runs it against stubbed binaries with `KALI_DRY_RUN=1` — if your helper can't
run dry, it can't merge.

### Development Environment

For install testing, use a disposable VM or container — **never** run
`sudo ./kalitelligence.sh` on your workstation (it changes firewall, torrc,
cron, system packages):

```bash
# smallest-footprint smoke test (VM only)
sudo ./kalitelligence.sh --preset custom --debug
sudo ./kalitelligence-v3-features.sh --only export   # single module
ti-doctor --verify
```

## Pull Request Process

### Before Submitting

1. **Test your changes** with `./verify-local.sh` (required) and, for installer
   behavior changes, in a clean disposable VM (`--preset custom --debug` first)
2. **Keep docs truthful**: every documented command/flag must be installed by
   the scripts — update README/FEATURES_V3/TROUBLESHOOTING alongside code
3. **Update CHANGELOG.md** under `[Unreleased]`
4. **Add dry-run coverage**: new helpers must honor `KALI_DRY_RUN=1` and die on
   bad input with a non-zero exit
5. **Run linting**: `shellcheck -S error` on both installers
6. **Squash commits** if you have multiple small commits

### PR Requirements

1. **Title**: Clear and descriptive (use conventional commits format)
   - `feat: add PDF report generation`
   - `fix: resolve race condition in parallel downloads`
   - `docs: update installation instructions`
   - `refactor: modularize tool installation functions`

2. **Description**: Include:
   - What changes were made
   - Why these changes were made
   - How to test the changes
   - Any breaking changes
   - Related issues (use "Fixes #123" syntax)

3. **Code Quality**:
   - Follow existing code style
   - Add comments for complex logic
   - No debug statements or TODOs
   - Proper error handling

### Review Process

1. Maintainers will review your PR
2. Address any feedback or requested changes
3. Once approved, your PR will be merged
4. Congratulations! 🎉

## Coding Standards

### Bash Style Guide

1. **Use `shellcheck`** for linting (errors are the gate, warnings pre-existing):
   ```bash
   shellcheck -S error kalitelligence.sh kalitelligence-v3-features.sh
   ./verify-local.sh
   ```

2. **Function naming**: Use snake_case
   ```bash
   install_tools() {
       # ...
   }
   ```

3. **Variables**: Use UPPERCASE for global, lowercase for local
   ```bash
   readonly LOG_DIR="/var/log/ti-suite"
   local temp_file="$1"
   ```

4. **Error handling**: Always check return codes
   ```bash
   if ! command -v git &>/dev/null; then
       die "Git is required but not installed"
   fi
   ```

5. **Quotes**: Always quote variables
   ```bash
   echo "$variable"  # Good
   echo $variable    # Bad
   ```

6. **Comments**: Use clear, descriptive comments
   ```bash
   # Download threat intelligence feeds
   # Retries up to 3 times with exponential backoff
   download_feeds() {
       # ...
   }
   ```

### Security Best Practices

1. **Input sanitization**: Never trust user input
   ```bash
   # Sanitize domain input
   sanitize_domain() {
       local domain="$1"
       # Remove any characters that aren't alphanumeric, dots, or hyphens
       echo "$domain" | sed 's/[^a-zA-Z0-9.-]//g'
   }
   ```

2. **Avoid command injection**: Use arrays for commands
   ```bash
   # Good
   local cmd=("nmap" "-sV" "$target")
   "${cmd[@]}"

   # Bad
   nmap -sV "$target"  # If $target contains spaces or special chars
   ```

3. **Secure temporary files**: Use mktemp
   ```bash
   local temp_file
   temp_file=$(mktemp) || die "Failed to create temp file"
   trap "rm -f '$temp_file'" EXIT
   ```

## Testing

### Rootless gate (always)

```bash
./verify-local.sh
```

Covers: `bash -n`, `shellcheck -S error`, embedded-Python compile, iocgrab
counts/defang/confidence, feed migration+search+export, STIX bundle shape,
enrich dry-run, and the bash helpers' dry-run/error matrix against stubs.

### Manual install testing (disposable VM/container only)

1. **Clean install**: fresh VM, `--preset custom --debug` first
2. **Matrix**: at least two distros (e.g. Kali + Fedora) for package-mapping changes
3. **Upgrade**: existing install → re-run → `ti-doctor --verify`
4. **Edge cases**: no network, low disk, re-run idempotency (run twice, diff `~/.bashrc`/cron)
5. **Destructive paths** (`--purge`, firewall): VM snapshots before/after

## Documentation

### README Updates

When adding features, update:

1. **Features section**: Describe the new capability
2. **Installation**: Add new flags or requirements
3. **Usage examples**: Show how to use the feature
4. **Quick reference**: Add to the quick reference card

### Inline Documentation

Add comments for:

- Complex algorithms
- Non-obvious workarounds
- Security considerations
- Performance optimizations

### External Documentation

For major features, consider:

- Separate HOWTO guides
- Video tutorials
- Architecture diagrams
- API documentation

## Community

### Communication Channels

- **GitHub Issues**: Bug reports and feature requests
- **GitHub Discussions**: Questions and community discussions
- **Email**: For security issues (see SECURITY.md)

### Getting Help

- Check existing documentation
- Search closed issues
- Ask in GitHub Discussions
- Join the community chat (if available)

### Recognition

Contributors will be recognized in:

- The README.md contributors section
- Release notes
- Annual contributor highlights

---

## Thank You!

Your contributions make Kalitelligence better for everyone. We appreciate your time and effort in improving this project! 🙏

For any questions, feel free to open an issue or discussion on GitHub.

# secret-guard

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Version](https://img.shields.io/badge/version-1.2.0-informational.svg)](#changelog)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen.svg)](#installation)

**secret-guard** is a lightweight, zero-dependency Python CLI tool designed to scan local directories, single files, and git repositories for accidentally leaked API keys, access tokens, private keys, passwords, and other sensitive credentials before they are committed or pushed.

---

## Table of Contents

- [Why secret-guard?](#why-secret-guard)
- [Features](#features)
- [Detected Secret Patterns](#detected-secret-patterns)
- [Installation](#installation)
- [Usage](#usage)
- [CLI Options](#cli-options)
- [Example Output](#example-output)
- [Inline Ignore & Filtering](#inline-ignore--filtering)
- [Exit Codes](#exit-codes)
- [Changelog](#changelog)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [Security Policy](#security-policy)
- [License](#license)

---

## Why secret-guard?

Accidentally committing an API key or private token to a public repository is one of the most common security mistakes in software development. Many existing scanners require heavy toolchains, external binaries, or complex setup.

`secret-guard` solves this by offering a **single-file, standard-library-only** Python scanner that runs anywhere Python 3 is installed — ideal for quick local checks, lightweight CI/CD pipelines, and pre-commit workflows.

---

## Features

- **Zero external dependencies** — uses only the Python standard library (`argparse`, `dataclasses`, `json`, `pathlib`, `re`, `sys`, `typing`).
- **Automatic secret masking** — truncates long token-like substrings in output by default (`--no-mask` to disable).
- **Text & JSON reports** — print to stdout or export structured reports via `-f json` and `-o report.json`.
- **Severity levels** — classifies findings as `CRITICAL`, `HIGH`, or `MEDIUM`.
- **Inline suppression** — skip false positives on specific lines using `# secret-guard: ignore`.
- **Binary & cache skipping** — skips common binary extensions, null-byte files, and build/cache folders.
- **CI/CD ready** — returns standard exit codes (`0` clean, `1` findings detected, `2` invalid path).

---

## Detected Secret Patterns

Out of the box, `secret-guard v1.2.0` checks files against the following rules:

| Rule Name | Severity | Pattern Description | Example Format |
| :--- | :---: | :--- | :--- |
| **Private Key Header** | `CRITICAL` | Detects PEM/OpenSSH private key headers | `-----BEGIN OPENSSH PRIVATE KEY-----` |
| **OpenAI API Key** | `HIGH` | Detects OpenAI keys (including `sk-proj-`) | `sk-proj-...` |
| **GitHub Token** | `HIGH` | Detects GitHub personal, OAuth, user/server, and refresh tokens | `ghp_...` |
| **AWS Access Key** | `HIGH` | Detects AWS IAM Access Key IDs | `AKIAXXXXXXXXXXXXXXXX` |
| **Google API Key** | `HIGH` | Detects Google API keys | `AIza...` |
| **Slack Token** | `HIGH` | Detects Slack tokens | `xoxb-...` |
| **Generic Secret Assignment** | `MEDIUM` | Detects hardcoded assignments to `api_key`, `secret`, `password`, or `token` | `api_key = "your_secret_value_here"` |

---

## Installation

No `pip install` or virtual environment is required. Clone the repository:

```bash
git clone [https://github.com/Nikt0sarik/secret-guard.git](https://github.com/Nikt0sarik/secret-guard.git)
cd secret-guard
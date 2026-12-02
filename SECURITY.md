# Security Policy

GPG Encrypt encrypts and decrypts parts of your notes, so security reports are
taken seriously. Thank you for helping keep its users safe.

## Supported Versions

Only the latest release gets security fixes. Obsidian updates plugins from the
Community Plugins screen, so please upgrade before reporting.

| Version | Supported          |
| ------- | ------------------ |
| 1.3.x   | :white_check_mark: |
| < 1.3   | :x:                |

Version 1.2.0 is the last one offered to Obsidian versions older than 1.11.4.
It will not get fixes: upgrade Obsidian to get 1.3.x. Versions up to 1.2.0
stored a saved passphrase in plain text in `data.json`. Since 1.3.0 it is moved
to Obsidian's Keychain automatically the first time the plugin loads.

## Reporting a Vulnerability

**Please do not open a public issue for security problems.**

Report it privately through GitHub:
[Security → Report a vulnerability](https://github.com/itslucho-com/Obsidian-Plugin-GPG-Inline-Encrypt/security/advisories/new).

Please include:

- The plugin, Obsidian and operating system versions (desktop or mobile)
- Whether you use the GPG executable or the built-in OpenPGP.js mode
- Steps to reproduce, and what an attacker could read or do

This is a one-person project maintained in my spare time. What to expect:

- A first reply within 7 days
- An assessment (accepted or declined, with the reason) within 30 days
- For accepted reports, a fixed release, then a published GitHub security
  advisory crediting you (unless you prefer to stay anonymous)

## Scope

In scope:

- Plaintext or passphrases leaking from the plugin (to disk, `data.json`,
  logs, the clipboard, synced files or the rendered note)
- Encrypted text that the plugin decrypts or shows without the right key
- Command injection or path tricks through how the plugin calls the GPG executable
- Problems in the code shipped in `main.js`

Out of scope (please report these upstream):

- Bugs in GnuPG, OpenPGP.js, Obsidian or your operating system
- Alerts about development-only dependencies (ESLint, TypeScript, esbuild),
  which are not included in the released plugin
- Attacks that need someone who already controls your unlocked device or vault

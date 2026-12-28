# Standards and OS MIME Registration Artifacts

This directory collects ready-to-validate registration and operating-system integration definitions for **`application/vnd.auditum+zip`** (`.auditum`), derived from §2.3 of [auditum-1.0-draft.md](../spec/auditum-1.0-draft.md).

## Current status

All files in this directory are **`[draft-spec]`** artifacts. `libmagic/auditum.magic` is locally verified with `file(1)` against the conformance fixtures; the Freedesktop XML and macOS plist snippets are syntax-validated (`xmllint`, `plutil`) and have not yet been installed into desktop OS registries. None of them has been submitted to IANA, the `file(1)` upstream repository, Freedesktop `shared-mime-info`, or Apple's system registry yet.

| Artifact | Purpose | Local validation |
|---|---|---|
| [iana-vnd-auditum-zip.txt](iana-vnd-auditum-zip.txt) | Draft RFC 6838 / RFC 6839 Vendor Tree media type registration template for `application/vnd.auditum+zip` | Structure and magic byte offsets checked against spec §2.3 |
| [libmagic/auditum.magic](libmagic/auditum.magic) | `file(1)` / `libmagic` magic rule recognizing fixed-offset `.auditum` headers | Verified via `file -m` and `file --mime-type -m` across all 19 positive fixtures, rejecting `neg-01`, `neg-02`, and plain `.zip` |
| [freedesktop/application-vnd-auditum+zip.xml](freedesktop/application-vnd-auditum+zip.xml) | Freedesktop `shared-mime-info` MIME type and magic rule definition | Validated for XML well-formedness via `xmllint --noout` |
| [macos/Info-uti-snippet.plist](macos/Info-uti-snippet.plist) | macOS/iOS `UTExportedTypeDeclarations` (`org.auditum.archive`) and `CFBundleDocumentTypes` snippet | Validated via `plutil -lint` |

## Local verification commands

```sh
# 1. Verify libmagic detection on positive fixtures and rejection of invalid headers
#    (Using MAGIC=... works consistently on both macOS BSD file(1) and Linux file(1).)
MAGIC="$PWD/standards/libmagic/auditum.magic" file --mime-type conformance/vectors/pos-*.auditum conformance/vectors/pairs/*.auditum
MAGIC="$PWD/standards/libmagic/auditum.magic:/usr/share/file/magic" file --mime-type conformance/vectors/pos-01-minimal-tier0-bare.auditum conformance/vectors/neg-01-compressed-mimetype.auditum conformance/vectors/neg-02-nonzero-mimetype-extra.auditum

# 2. Validate Freedesktop shared-mime-info XML
xmllint --noout standards/freedesktop/application-vnd-auditum+zip.xml

# 3. Validate macOS UTI Info.plist snippet (macOS)
plutil -lint standards/macos/Info-uti-snippet.plist
```

## Installing locally for development

- **Linux (Freedesktop)**: copy `standards/freedesktop/application-vnd-auditum+zip.xml` to `~/.local/share/mime/packages/` and run `update-mime-database ~/.local/share/mime`.
- **macOS / Linux `file(1)`**: pass `-m standards/libmagic/auditum.magic` or append its rules to `~/.magic`.
- **macOS app bundles**: merge `UTExportedTypeDeclarations` and `CFBundleDocumentTypes` from `standards/macos/Info-uti-snippet.plist` into the host application's `Info.plist`.

# Security policy

Please report vulnerabilities privately to **contact@drakondefense.com** with "SECURITY" in the subject. Include the version (`mavforensics --version`), a description, and if possible a minimal `.tlog` that reproduces it. We aim to acknowledge within 5 business days.

Do not include real signing keys or passphrases in reports. Rotate any key that has been shared.

## Scope and design

- `mavforensics` parses untrusted input (log files). Parsers are fuzzed (`go test -fuzz`), input size is capped (`--max-mb`), and the tool uses only the Go standard library.
- Keys are read only from files, held in memory for the run, and zeroed afterwards. They never appear in output.
- The tool makes no network connections and writes no files.

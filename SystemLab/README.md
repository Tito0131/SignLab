# SystemLab 0.0.1

Independent iOS educational diagnostics app. Observes public process metadata, architecture, VM page size, uptime, CPU count, physical RAM and a bounded temporary-file round trip inside its own container. Exports JSON on demand. No networking, private APIs, privileged operations, device modifications, or exploit tests. It cannot establish that system-wide sandbox enforcement works or that a device is vulnerable.

Built as an unsigned ARM64 IPA for normal authorized installation. Separate bundle ID from SignLab; leave SignLab 0.0.16 installed unchanged for its expiration test. Use Inspect and Export JSON. The scratch test writes and deletes a small file only inside SystemLab's temporary directory. Export contains public device information and own process ID, not unique device identifiers or private keys.

Future work: educational process isolation and memory-management demonstrations, synthetic security models and ordinary diagnostic reliability.

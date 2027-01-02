[English](SANDBOX.md) | [Español](SANDBOX.es.md)

# Docker command sandbox

`loto sandbox run` executes an argument vector in a Docker image that is already available locally. It does not pull an image, start a shell implicitly, or contact a target.

```powershell
loto sandbox run --image agente-loto-mcp:local --command python --arg=-c --arg="print('synthetic')"
```

Use `--arg` once per argument. Prefix option-like values with `--arg=` (for example, `--arg=-c`) so the CLI parser does not mistake them for sandbox options. `--command-json` accepts a JSON string array as an alternative. `--input <path>` reads a local file and sends its bytes to stdin; it does not mount the file in the container.

Defaults are a 30-second timeout, 256 MiB memory, one CPU, 64 processes, an 8 MiB input cap, and a 1 MiB output cap per stream. These limits can be adjusted within the ranges enforced by the runner. A nonzero process exit, timeout, output overflow, or cleanup error returns a nonzero CLI exit status and a structured JSON result.

The runner requests `--network=none`, a read-only root filesystem, no host mounts or forwarded host environment, UID 65534, dropped Linux capabilities, `no-new-privileges`, bounded resources, and a small `noexec` `/tmp`. It removes the container after execution, including timeout/output-limit cases.

This is Docker container isolation, not a VM or a certified hostile-code boundary. The container shares the host kernel and Docker daemon, the image's provenance is not verified, and the runner relies on Docker's default seccomp profile. Use trusted local images and synthetic inputs; do not use this as the only control for hostile code or production workloads. The sandbox does not authorize or perform network scans, including against Metasploitable3.

# Windows Device Snapshot

Capture Windows device and installation identifiers and compare them before and after an SSD replacement or Windows reinstall.

The read-only x64 C# console app targets .NET Framework 4.8. It runs as an ordinary executable and does not invoke PowerShell scripts or change execution policies. Build with a .NET SDK and the .NET Framework 4.8 targeting pack.

## Open the console menu

Double-click `DeviceSnapshot.exe`, or run it without arguments in a terminal. It reads this PC, displays a summary without raw identifiers, and waits for a numbered choice.

1. Rescan and show summary
2. Save a private snapshot
3. Compare a saved snapshot with this PC
4. Command-line help
5. Exit

Saving a private snapshot requires a file path. Comparing hides exact values unless you choose to show them. Use `--menu` to explicitly request the menu when input is redirected.

## Capture and compare

Save both private snapshots somewhere that will survive the reinstall, such as an external drive. The application does not automatically upload or transmit snapshots. Output paths must be new.

```text
DeviceSnapshot.exe capture before.snapshot.json --include-identifiers
DeviceSnapshot.exe capture after.snapshot.json --include-identifiers
DeviceSnapshot.exe compare before.snapshot.json after.snapshot.json
DeviceSnapshot.exe compare before.snapshot.json --current --show-values
DeviceSnapshot.exe share after.snapshot.json share.json
```

A plain `capture` produces a redacted inventory outline. `share` creates the same kind of outline from a private capture. Shared output contains only known category and field names and read statuses. It drops all field values, record keys and the capture timestamp. A redacted snapshot cannot be compared. Comparison prints field names and statuses by default. Add `--show-values` to print the old and new values for changed fields and values for added or removed records in your local terminal. `--current` reads the current PC and compares in memory without saving a second snapshot. The utility observes changes made outside it. Keep private snapshots and value-bearing comparison output out of Git and public issue reports.

## What it reads

- SMBIOS UUID, system and chassis details, board details, BIOS, firmware boot mode and Secure Boot state.
- Physical drives, Windows disk identifiers, GPT disk and partition GUIDs, and file-system serials. Windows disk numbers connect partitions to their disk. Drive letters are recorded as observations and can change. The current Windows disk and partition also have a logical comparison role so a replacement can be detected even when its hardware ID differs.
- RAM module locator, manufacturer, part number, serial number, and capacity from the firmware's memory-device records.
- NVMe namespace ID (NSID), NGUID, and EUI-64 from the Windows device-level Identify Namespace query. NSID is local to an NVMe subsystem and may be the same on different drives. The report records IDs only when returned by the device or storage driver. If the driver leaves NSID empty in that response, the tool also accepts a controller-reported list containing exactly one active namespace. SATA drives and USB bridges that do not expose a native NVMe device are outside this query.
- Windows build and installation values, MachineGuid, computer SID, the executing account SID, and fingerprints computed from standard OpenSSH host public-key files.
- Real network hardware and disabled network devices where Windows reports them, current and permanent MACs, CPU identification fields, GPU and USB PnP instance IDs, and monitor identification fields from EDID exposed by Windows.
- TPM properties and, when exposed, a SHA-256 digest of the CNG endorsement public-key blob. This digest is for comparing this utility's own captures. It is not a private key, attestation result, or a guarantee of matching another tool's encoding.
- The Windows publisher system ID and its reported source where Windows exposes it. In an unpackaged build the publisher scope follows the Windows API's unpackaged-app behavior.
- NVIDIA GPU UUID and board serial where the installed NVIDIA utility exposes them. Windows GPU inventory is available independently of that utility.
- Optional Windows uninstall registration names, publishers, versions and registry IDs with `--include-apps --include-identifiers`. Applications define their own private installation IDs. Windows uninstall registration is not a substitute for those IDs.

Providers can return missing data, placeholders, access errors or unsupported-device results. CPU IDs, model names and PCI vendor/device codes can be shared among the same product model. USB bridge IDs may describe the bridge, and PnP instance IDs may depend on the port or OS. The tool leaves ambiguous or incomplete matches unclassified.

## Example

```text
Disk #1 Serial: changed
Partition #1 PartitionGuid: changed
Summary: changed=2, unchanged=4
```

The snapshots in [examples](examples) are synthetic. Running `DeviceSnapshot.exe compare examples/before.json examples/after.json --show-values` displays changes such as `Disk #1 Serial: changed "SYNTHETIC-SSD-ONE" -> "SYNTHETIC-SSD-TWO"`.

## Build

```text
dotnet build -c Release
```

The executable is built at `bin/Release/net48/DeviceSnapshot.exe`. Run it on Windows with .NET Framework 4.8 or later. Start as a standard user. If an optional provider needs elevated access, the report records the access failure.

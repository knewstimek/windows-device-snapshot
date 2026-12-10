using System;
using System.Collections.Generic;
using System.Linq;

namespace WindowsDeviceSnapshot
{
    public sealed class Snapshot
    {
        internal static readonly string[] Groups =
        {
            "System", "Board", "BIOS", "Chassis", "Windows", "Account", "Network", "PhysicalDisk", "Disk",
            "Partition", "Volume", "NvmeNamespace", "Memory", "CPU", "GPU", "Nvidia", "Monitor", "USB", "TPM", "PublisherId", "SSH", "App"
        };

        internal static readonly HashSet<string> FieldNames = new HashSet<string>(StringComparer.Ordinal)
        {
            "Manufacturer", "Vendor", "Name", "Model", "Product", "SKU", "Version", "Serial", "AssetTag",
            "UUID", "Firmware", "BootMode", "SecureBoot", "HostName", "MachineGuid", "MachineSid",
            "AccountSid", "Edition", "Build", "InstallDate", "NetworkGuid", "MAC", "PermanentMAC",
            "Enabled", "InstanceId", "State", "Bus", "HardwareId", "DiskGuid", "DiskNumber",
            "DiskIdentity", "PartitionNumber", "PartitionGuid", "PartitionStyle", "DriveLetter",
            "FileSystem", "VolumeSerial", "InventoryId", "Capacity", "ProcessorId", "Architecture",
            "BoardSerial", "Fingerprint", "KeyType", "EkBlobSha256", "Source", "PublisherSystemId",
            "Slot", "PartNumber", "NamespaceId", "Nguid", "Eui64"
        };

        private static readonly HashSet<string> Statuses = new HashSet<string>(StringComparer.Ordinal)
        {
            "ok", "not present", "access denied", "unavailable", "read failed", "not collected"
        };

        public int Version { get; set; } = 1;
        public string CapturedUtc { get; set; }
        public bool Redacted { get; set; }
        public List<Observation> Records { get; set; } = new List<Observation>();

        internal Snapshot ForSharing()
        {
            return new Snapshot
            {
                Redacted = true,
                Records = Records.Where(row => Groups.Contains(row.Group)).Select(row => new Observation
                {
                    Group = row.Group,
                    Status = Statuses.Contains(row.Status) ? row.Status : "unavailable",
                    Fields = row.Fields.Keys.Where(FieldNames.Contains)
                        .ToDictionary(field => field, field => (string)null, StringComparer.Ordinal)
                }).ToList()
            };
        }
    }

    public sealed class Observation
    {
        public string Group { get; set; }
        public string Key { get; set; }
        public string Status { get; set; } = "ok";
        public Dictionary<string, string> Fields { get; set; } = new Dictionary<string, string>(StringComparer.Ordinal);
    }
}

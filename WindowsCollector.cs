using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;

namespace WindowsDeviceSnapshot
{
    internal sealed class WindowsCollector
    {
        private const string Cim = @"root\cimv2";
        private const string Storage = @"root\Microsoft\Windows\Storage";
        private readonly Snapshot result = new Snapshot { CapturedUtc = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture) };
        private readonly Dictionary<string, string> diskKeys = new Dictionary<string, string>();
        private readonly Dictionary<string, string> volumeKeys = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        internal static Snapshot Capture(bool includeApps)
        {
            var collector = new WindowsCollector();
            collector.Collect(includeApps);
            return collector.result;
        }

        private void Collect(bool includeApps)
        {
            Query("System", Cim, "Win32_ComputerSystemProduct", null, _ => "system",
                "UUID:UUID", "Manufacturer:Vendor", "Model:Name", "Serial:IdentifyingNumber", "SKU:SKUNumber");
            Query("Board", Cim, "Win32_BaseBoard", null, row => First(Value(row, "SerialNumber"), Value(row, "Tag")),
                "Manufacturer", "Product", "Serial:SerialNumber", "Version");
            Query("BIOS", Cim, "Win32_BIOS", null, _ => "bios",
                "Manufacturer", "Version:SMBIOSBIOSVersion", "Serial:SerialNumber");
            Query("Chassis", Cim, "Win32_SystemEnclosure", null, row => First(Value(row, "SerialNumber"), Value(row, "Tag")),
                "Manufacturer", "Serial:SerialNumber", "AssetTag:SMBIOSAssetTag");
            Run("BIOS", () => Add("BIOS", "boot-settings",
                "BootMode", NativeIdentity.BootMode(), "SecureBoot",
                ReadRegistry(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled")));
            Run("Windows", () => Add("Windows", "installation", "HostName", Environment.MachineName,
                "MachineGuid", ReadRegistry(@"SOFTWARE\Microsoft\Cryptography", "MachineGuid"),
                "Edition", ReadRegistry(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "EditionID"),
                "Build", ReadRegistry(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild"),
                "Version", ReadRegistry(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DisplayVersion"),
                "InstallDate", ReadRegistry(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "InstallDate")));
            Run("Account", () =>
            {
                using (var identity = WindowsIdentity.GetCurrent())
                    Add("Account", "caller", "Name", identity.Name, "AccountSid", identity.User?.Value);
            });
            Query("Account", Cim, "Win32_UserAccount", "LocalAccount = TRUE AND SID LIKE '%-500'", _ => "computer",
                "MachineSid:SID");
            var computer = result.Records.FirstOrDefault(row => row.Group == "Account" && row.Key == "computer");
            if (computer != null && computer.Fields["MachineSid"] is string admin && admin.EndsWith("-500", StringComparison.Ordinal))
                computer.Fields["MachineSid"] = admin.Substring(0, admin.Length - 4);

            Query("Network", @"root\StandardCimv2", "MSFT_NetAdapter", "HardwareInterface = TRUE",
                row => First(Value(row, "PermanentAddress"), Value(row, "PnPDeviceID")),
                "Name", "Model:InterfaceDescription", "NetworkGuid:InterfaceGuid", "MAC:MacAddress", "PermanentMAC:PermanentAddress",
                "InstanceId:PnPDeviceID", "State:InterfaceOperationalStatus");
            Query("Network", Cim, "Win32_PnPEntity", "PNPClass = 'Net' AND ConfigManagerErrorCode = 22",
                row => Value(row, "PNPDeviceID"), "Name", "InstanceId:PNPDeviceID", "State:ConfigManagerErrorCode");

            CollectDisks();
            Query("Memory", Cim, "Win32_PhysicalMemory", null,
                row => First(Value(row, "DeviceLocator"), Value(row, "Tag")),
                "Slot:DeviceLocator", "Manufacturer", "PartNumber", "Serial:SerialNumber", "Capacity");
            Query("CPU", Cim, "Win32_Processor", null, row => Value(row, "DeviceID"),
                "Name", "Manufacturer", "ProcessorId", "Architecture");
            Query("GPU", Cim, "Win32_VideoController", null, row => Value(row, "PNPDeviceID"),
                "Name", "InstanceId:PNPDeviceID");
            Query("Monitor", @"root\wmi", "WmiMonitorID", null,
                row => First(Value(row, "SerialNumberID"), Value(row, "InstanceName")),
                "Name:UserFriendlyName", "Manufacturer:ManufacturerName", "Product:ProductCodeID",
                "Serial:SerialNumberID", "InstanceId:InstanceName", "Enabled:Active");
            Query("USB", Cim, "Win32_PnPEntity", @"PNPDeviceID LIKE 'USB\\%'", row => Value(row, "PNPDeviceID"),
                "Name", "Manufacturer", "InstanceId:PNPDeviceID", "State:ConfigManagerErrorCode");

            Query("TPM", @"root\CIMV2\Security\MicrosoftTpm", "Win32_Tpm", null, _ => "chip",
                "Manufacturer:ManufacturerIdTxt", "Version:SpecVersion", "Firmware:ManufacturerVersion", "Enabled:IsEnabled_InitialValue", "State:IsActivated_InitialValue");
            if (result.Records.Any(row => row.Group == "TPM" && row.Status == "ok"))
                Run("TPM", () =>
                {
                    var hash = NativeIdentity.EndorsementBlobHash();
                    if (hash == null)
                        Missing("TPM", "unavailable", "endorsement");
                    else
                        Add("TPM", "endorsement", "EkBlobSha256", hash);
                });
            Run("PublisherId", () =>
            {
                var identity = NativeIdentity.PublisherIdentity();
                if (identity == null)
                    Missing("PublisherId", "unavailable");
                else
                    Add("PublisherId", "publisher", "PublisherSystemId", identity.Item1, "Source", identity.Item2);
            });
            Run("Nvidia", () =>
            {
                var gpus = NativeIdentity.NvidiaIdentities();
                if (gpus.Count == 0)
                    Missing("Nvidia", "unavailable");
                foreach (var gpu in gpus)
                    Add("Nvidia", First(gpu[0], gpu[2]), "UUID", gpu[0], "BoardSerial", gpu[1], "HardwareId", gpu[2]);
            });
            Run("SSH", CollectSsh);
            if (includeApps)
                Run("App", CollectApps);
            else
                Missing("App", "not collected");
        }

        private void CollectDisks()
        {
            Query("PhysicalDisk", Storage, "MSFT_PhysicalDisk", null,
                row => First(Value(row, "SerialNumber"), Value(row, "UniqueId")),
                "Model:FriendlyName", "Serial:SerialNumber", "HardwareId:UniqueId", "Firmware:FirmwareVersion", "Bus:BusType", "Capacity:Size");
            Query("Disk", Storage, "MSFT_Disk", null, row =>
            {
                string key = IsTrue(row, "IsBoot") ? "windows-disk" :
                    First(Value(row, "UniqueId"), Value(row, "SerialNumber"), Value(row, "Guid"));
                string number = Value(row, "Number");
                if (number != null)
                    diskKeys[number] = key;
                return key;
            }, "DiskNumber:Number", "Model:FriendlyName", "Serial:SerialNumber", "HardwareId:UniqueId",
                "DiskGuid:Guid", "Bus:BusType", "PartitionStyle", "Capacity:Size");
            CollectNvmeNamespaces();
            string systemDrive = Environment.GetEnvironmentVariable("SystemDrive");
            Query("Partition", Storage, "MSFT_Partition", null, row =>
            {
                string letter = Drive(row);
                string key = letter != null && string.Equals(letter + ":", systemDrive, StringComparison.OrdinalIgnoreCase)
                    ? "windows-volume" : First(Value(row, "Guid"), Value(row, "ObjectId"));
                if (letter != null && key != null)
                    volumeKeys[letter + ":"] = key;
                return key;
            }, "PartitionGuid:Guid", "DiskNumber", "PartitionNumber", "DriveLetter", "Capacity:Size");
            foreach (var partition in result.Records.Where(row => row.Group == "Partition" && row.Status == "ok"))
            {
                if (partition.Fields.TryGetValue("DiskNumber", out string number) && number != null &&
                    diskKeys.TryGetValue(number, out string diskKey))
                    partition.Fields["DiskIdentity"] = diskKey;
                if (partition.Fields.TryGetValue("DriveLetter", out string letter) && letter == "\0")
                    partition.Fields["DriveLetter"] = null;
            }
            Query("Volume", Cim, "Win32_Volume", null, row =>
            {
                string letter = Value(row, "DriveLetter");
                return letter != null && volumeKeys.TryGetValue(letter, out string key) ? key : Value(row, "DeviceID");
            }, "DriveLetter", "InventoryId:DeviceID", "FileSystem", "VolumeSerial:SerialNumber", "Capacity");
            foreach (var volume in result.Records.Where(row => row.Group == "Volume" && row.Status == "ok"))
            {
                if (uint.TryParse(volume.Fields["VolumeSerial"], NumberStyles.None, CultureInfo.InvariantCulture, out uint serial))
                    volume.Fields["VolumeSerial"] = serial.ToString("X8", CultureInfo.InvariantCulture);
            }
        }

        private void CollectNvmeNamespaces()
        {
            var disks = result.Records.Where(row => row.Group == "Disk" && row.Status == "ok" &&
                row.Fields.TryGetValue("Bus", out string bus) && bus == "17").ToArray();
            foreach (var disk in disks)
            {
                if (!int.TryParse(disk.Fields["DiskNumber"], NumberStyles.None, CultureInfo.InvariantCulture, out int number))
                    continue;

                Run("NvmeNamespace", () =>
                {
                    var identity = NvmeIdentity.Read(number);
                    if (identity == null || First(identity.NamespaceId, identity.Nguid, identity.Eui64) == null)
                        Missing("NvmeNamespace", "unavailable", disk.Key);
                    else
                        Add("NvmeNamespace", disk.Key, "DiskNumber", disk.Fields["DiskNumber"],
                            "NamespaceId", identity.NamespaceId, "Source", identity.NamespaceIdSource, "Nguid", identity.Nguid, "Eui64", identity.Eui64);
                }, disk.Key);
            }
        }

        private void CollectSsh()
        {
            string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ssh");
            if (!Directory.Exists(directory))
            {
                Missing("SSH", "not present");
                return;
            }

            int count = 0;
            foreach (string path in Directory.EnumerateFiles(directory, "ssh_host_*_key.pub"))
            {
                if (new FileInfo(path).Length > 64 * 1024)
                    continue;
                var parts = File.ReadLines(path).FirstOrDefault()?.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts == null || parts.Length < 2)
                    continue;
                try
                {
                    Add("SSH", Path.GetFileName(path),
                        "KeyType", parts[0], "Fingerprint", "SHA256:" + NativeIdentity.Sha256(Convert.FromBase64String(parts[1])).TrimEnd('='));
                    count++;
                }
                catch (FormatException) { }
            }
            if (count == 0)
                Missing("SSH", "unavailable");
        }

        private void CollectApps()
        {
            const string uninstall = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
            foreach (var scope in new[] { Tuple.Create(RegistryHive.LocalMachine, RegistryView.Registry64),
                Tuple.Create(RegistryHive.LocalMachine, RegistryView.Registry32), Tuple.Create(RegistryHive.CurrentUser, RegistryView.Registry64) })
            {
                using (var root = RegistryKey.OpenBaseKey(scope.Item1, scope.Item2))
                using (var apps = root.OpenSubKey(uninstall))
                {
                    if (apps == null)
                        continue;
                    foreach (string subkey in apps.GetSubKeyNames())
                    {
                        using (var app = apps.OpenSubKey(subkey))
                        {
                            if (!(app?.GetValue("DisplayName") is string name) || string.IsNullOrWhiteSpace(name))
                                continue;
                            Add("App", scope.Item1 + "/" + scope.Item2 + "/" + subkey, "Name", name,
                                "Vendor", app.GetValue("Publisher") as string, "Version", app.GetValue("DisplayVersion") as string,
                                "InventoryId", subkey);
                        }
                    }
                }
            }
        }

        private void Query(string group, string scope, string table, string filter, Func<ManagementBaseObject, string> key,
            params string[] fields)
        {
            Run(group, () =>
            {
                int found = 0;
                string statement = "SELECT * FROM " + table + (filter == null ? "" : " WHERE " + filter);
                using (var query = new ManagementObjectSearcher(new ManagementScope(scope), new ObjectQuery(statement),
                    new EnumerationOptions { ReturnImmediately = true, Rewindable = false, Timeout = TimeSpan.FromSeconds(4) }))
                using (var rows = query.Get())
                {
                    foreach (ManagementBaseObject row in rows)
                    using (row)
                    {
                        string rowKey = key(row);
                        if (group == "Network" && rowKey != null &&
                            result.Records.Any(item => item.Group == group && item.Fields.TryGetValue("InstanceId", out string id) &&
                                string.Equals(id, Value(row, "PNPDeviceID"), StringComparison.OrdinalIgnoreCase)))
                            continue;
                        var record = new Observation { Group = group, Key = rowKey };
                        foreach (string field in fields)
                        {
                            string[] mapping = field.Split(':');
                            record.Fields[mapping[0]] = Value(row, mapping.Length == 1 ? mapping[0] : mapping[1]);
                        }
                        result.Records.Add(record);
                        found++;
                    }
                }
                if (found == 0 && !result.Records.Any(row => row.Group == group && row.Status == "ok"))
                    Missing(group, "not present");
            });
        }

        private void Run(string group, Action action, string key = null)
        {
            try { action(); }
            catch (Exception error) when (error is UnauthorizedAccessException || error is System.Security.SecurityException)
            {
                Missing(group, "access denied", key);
            }
            catch (ManagementException error)
            {
                string status = error.ErrorCode == ManagementStatus.AccessDenied ? "access denied" :
                    error.ErrorCode == ManagementStatus.InvalidClass || error.ErrorCode == ManagementStatus.InvalidNamespace
                        ? "unavailable" : "read failed";
                Missing(group, status, key);
            }
            catch (System.ComponentModel.Win32Exception error)
            {
                string status = error.NativeErrorCode == 5 ? "access denied" :
                    error.NativeErrorCode == 1 || error.NativeErrorCode == 50 ? "unavailable" : "read failed";
                Missing(group, status, key);
            }
            catch (Exception error) when (error is IOException || error is InvalidOperationException || error is COMException)
            {
                Missing(group, "read failed", key);
            }
        }

        private void Add(string group, string key, params string[] pairs)
        {
            var row = new Observation { Group = group, Key = key };
            for (int i = 0; i < pairs.Length; i += 2)
                row.Fields.Add(pairs[i], Clean(pairs[i + 1]));
            result.Records.Add(row);
        }

        private void Missing(string group, string status, string key = null)
        {
            result.Records.Add(new Observation { Group = group, Key = key, Status = status });
        }

        private static string ReadRegistry(string path, string name)
        {
            using (var key = Registry.LocalMachine.OpenSubKey(path))
                return Clean(Convert.ToString(key?.GetValue(name), CultureInfo.InvariantCulture));
        }

        private static string Value(ManagementBaseObject row, string name)
        {
            var property = row.Properties.Cast<PropertyData>().FirstOrDefault(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
            object value = property?.Value;
            if (value is ushort[] letters)
                return Clean(new string(letters.TakeWhile(letter => letter != 0).Select(letter => (char)letter).ToArray()));
            return value is Array ? null : Clean(Convert.ToString(value, CultureInfo.InvariantCulture));
        }

        private static string Clean(string value)
        {
            value = value?.Trim().Trim('\0');
            if (string.IsNullOrWhiteSpace(value) || value.Equals("Default string", StringComparison.OrdinalIgnoreCase) ||
                value.Equals("To be filled by O.E.M.", StringComparison.OrdinalIgnoreCase) ||
                value.Equals("Not specified", StringComparison.OrdinalIgnoreCase) ||
                value.Equals("System Serial Number", StringComparison.OrdinalIgnoreCase))
                return null;
            if (Guid.TryParse(value, out Guid id) && (id == Guid.Empty || id == new Guid("ffffffff-ffff-ffff-ffff-ffffffffffff")))
                return null;
            return value;
        }

        private static string First(params string[] values) => values.FirstOrDefault(value => !string.IsNullOrWhiteSpace(value));
        private static bool IsTrue(ManagementBaseObject row, string name) => bool.TryParse(Value(row, name), out bool value) && value;
        private static string Drive(ManagementBaseObject row) => Value(row, "DriveLetter");
    }
}

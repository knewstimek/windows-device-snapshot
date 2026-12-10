using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace WindowsDeviceSnapshot
{
    internal static class NativeIdentity
    {
        internal static string BootMode()
        {
            return GetFirmwareType(out int type) ? type == 2 ? "UEFI" : type == 1 ? "BIOS" : null : null;
        }

        internal static string Sha256(byte[] bytes)
        {
            using (var hash = SHA256.Create())
                return Convert.ToBase64String(hash.ComputeHash(bytes));
        }

        internal static string EndorsementBlobHash()
        {
            int status = NCryptOpenStorageProvider(out IntPtr provider, "Microsoft Platform Crypto Provider", 0);
            if (status != 0)
                return ReadError(status);
            try
            {
                const string field = "PCP_EKPUB";
                status = NCryptGetProperty(provider, field, null, 0, out int size, 0);
                if (status != 0)
                    return ReadError(status);
                if (size <= 0 || size > 65536)
                    return null;
                var blob = new byte[size];
                status = NCryptGetProperty(provider, field, blob, blob.Length, out int written, 0);
                if (status != 0)
                    return ReadError(status);
                if (written <= 0 || written > blob.Length)
                    return null;
                Array.Resize(ref blob, written);
                return "SHA256:" + Sha256(blob).TrimEnd('=');
            }
            finally { NCryptFreeObject(provider); }
        }

        private static string ReadError(int status)
        {
            if (status == 5 || status == unchecked((int)0x80090010) || status == unchecked((int)0x80070005))
                throw new UnauthorizedAccessException();
            return null;
        }

        internal static Tuple<string, string> PublisherIdentity()
        {
            var system = WinRtType("Windows.System.Profile.SystemIdentification");
            var readerType = WinRtType("Windows.Storage.Streams.DataReader");
            var infoType = WinRtType("Windows.System.Profile.SystemIdentificationInfo");
            var bufferType = WinRtType("Windows.Storage.Streams.IBuffer");
            if (system == null || readerType == null || infoType == null || bufferType == null)
                return null;
            object reader = null;
            try
            {
                object info = system.GetMethod("GetSystemIdForPublisher")?.Invoke(null, null);
                if (info == null)
                    return null;
                var source = infoType.GetProperty("Source")?.GetValue(info)?.ToString();
                var buffer = infoType.GetProperty("Id")?.GetValue(info);
                if (buffer == null || string.IsNullOrEmpty(source) || source == "None")
                    return null;
                uint length = (uint)bufferType.GetProperty("Length").GetValue(buffer);
                if (length == 0 || length > 4096)
                    return null;
                reader = readerType.GetMethod("FromBuffer")?.Invoke(null, new[] { buffer });
                if (reader == null)
                    return null;
                var bytes = new byte[length];
                var readBytes = readerType.GetMethod("ReadBytes", new[] { typeof(byte[]) });
                if (readBytes == null)
                    return null;
                readBytes.Invoke(reader, new object[] { bytes });
                return Tuple.Create(Convert.ToBase64String(bytes), source);
            }
            catch (TargetInvocationException error) when (error.InnerException is UnauthorizedAccessException)
            {
                throw new UnauthorizedAccessException();
            }
            catch (Exception error) when (error is TargetInvocationException || error is NotSupportedException || error is TypeLoadException)
            {
                return null;
            }
            finally { (reader as IDisposable)?.Dispose(); }
        }

        private static Type WinRtType(string name)
        {
            return Type.GetType(name + ", Windows, ContentType=WindowsRuntime", false);
        }

        internal static List<string[]> NvidiaIdentities()
        {
            var values = new List<string[]>();
            string[] paths =
            {
                Path.Combine(Environment.SystemDirectory, "nvidia-smi.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"NVIDIA Corporation\NVSMI\nvidia-smi.exe")
            };

            foreach (string path in paths)
            {
                if (!File.Exists(path))
                    continue;
                var start = new ProcessStartInfo(path, "--query-gpu=uuid,serial,pci.bus_id --format=csv,noheader,nounits")
                {
                    UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
                };
                using (var process = Process.Start(start))
                {
                    var output = process.StandardOutput.ReadToEndAsync();
                    var errors = process.StandardError.ReadToEndAsync();
                    if (!process.WaitForExit(4000))
                    {
                        try { process.Kill(); } catch (InvalidOperationException) { }
                        continue;
                    }
                    if (process.ExitCode != 0 || !output.Wait(500) || !errors.Wait(500))
                        continue;
                    foreach (var line in output.Result.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        var parts = line.Split(',');
                        if (parts.Length != 3)
                            continue;
                        for (int i = 0; i < parts.Length; i++)
                        {
                            parts[i] = parts[i].Trim();
                            if (parts[i].StartsWith("[", StringComparison.Ordinal) || parts[i] == "N/A" || parts[i].Length == 0)
                                parts[i] = null;
                        }
                        if (parts[0] != null || parts[2] != null)
                            values.Add(parts);
                    }
                }
                if (values.Count != 0)
                    break;
            }
            return values;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFirmwareType(out int firmwareType);

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        private static extern int NCryptOpenStorageProvider(out IntPtr provider, string name, int flags);

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        private static extern int NCryptGetProperty(IntPtr handle, string name, byte[] output, int length, out int written, int flags);

        [DllImport("ncrypt.dll")]
        private static extern int NCryptFreeObject(IntPtr handle);
    }
}

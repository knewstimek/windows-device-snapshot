using System;
using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace WindowsDeviceSnapshot
{
    internal sealed class NvmeIdentity
    {
        private const uint QueryStorageProperty = 0x002D1400;
        private const int AdapterProtocolSpecificProperty = 49;
        private const int DeviceProtocolSpecificProperty = 50;
        private const int ProtocolNvme = 3;
        private const int DataTypeIdentify = 1;
        private const int IdentifySpecificNamespace = 0;
        private const int IdentifyActiveNamespaces = 2;
        private const int ProtocolOffset = 8;
        private const int ProtocolSize = 40;
        private const int IdentifySize = 4096;
        private const int RequestSubValue = ProtocolOffset + 12;
        private const int DataOffset = ProtocolOffset + 16;
        private const int DataLength = ProtocolOffset + 20;
        private const int NamespaceGuidOffset = 104;
        private const int NamespaceEuiOffset = 120;

        internal string NamespaceId { get; private set; }
        internal string NamespaceIdSource { get; private set; }
        internal string Nguid { get; private set; }
        internal string Eui64 { get; private set; }

        internal static NvmeIdentity Read(int diskNumber)
        {
            string path = @"\\.\PhysicalDrive" + diskNumber.ToString(CultureInfo.InvariantCulture);
            using (var disk = CreateFile(path, 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero))
            {
                if (disk.IsInvalid)
                    throw new Win32Exception(Marshal.GetLastWin32Error());

                var buffer = Query(disk, DeviceProtocolSpecificProperty, IdentifySpecificNamespace, out int payload, true);
                if (buffer == null)
                    return null;

                uint nsid = BitConverter.ToUInt32(buffer, RequestSubValue);
                string source = "IdentifyNamespace";
                if (nsid == 0 || nsid == uint.MaxValue)
                {
                    nsid = ReadSingleActiveNamespace(disk, DeviceProtocolSpecificProperty);
                    if (nsid == 0)
                        nsid = ReadSingleActiveNamespace(disk, AdapterProtocolSpecificProperty);
                    source = "IdentifyActiveNamespaceList";
                }
                return new NvmeIdentity
                {
                    NamespaceId = nsid == 0 ? null : nsid.ToString(CultureInfo.InvariantCulture),
                    NamespaceIdSource = nsid == 0 ? null : source,
                    Nguid = Identifier(buffer, payload + NamespaceGuidOffset, 16),
                    Eui64 = Identifier(buffer, payload + NamespaceEuiOffset, 8)
                };
            }
        }

        private static uint ReadSingleActiveNamespace(SafeFileHandle disk, int property)
        {
            var buffer = Query(disk, property, IdentifyActiveNamespaces, out int payload, false);
            if (buffer == null)
                return 0;
            uint first = BitConverter.ToUInt32(buffer, payload);
            // A multi-namespace list does not identify which namespace belongs to this disk handle.
            return first != uint.MaxValue && BitConverter.ToUInt32(buffer, payload + sizeof(uint)) == 0 ? first : 0;
        }

        private static byte[] Query(SafeFileHandle disk, int property, int identifyCode, out int payload, bool reportError)
        {
            payload = 0;
            var buffer = new byte[ProtocolOffset + ProtocolSize + IdentifySize];
            SetInt32(buffer, 0, property);
            SetInt32(buffer, ProtocolOffset, ProtocolNvme);
            SetInt32(buffer, ProtocolOffset + 4, DataTypeIdentify);
            SetInt32(buffer, ProtocolOffset + 8, identifyCode);
            // A zero subvalue requests the device namespace or the list from the beginning.
            SetInt32(buffer, DataOffset, ProtocolSize);
            SetInt32(buffer, DataLength, IdentifySize);
            if (!DeviceIoControl(disk, QueryStorageProperty, buffer, buffer.Length, buffer, buffer.Length,
                out int returned, IntPtr.Zero))
            {
                if (reportError)
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                return null;
            }

            if (returned < ProtocolOffset + ProtocolSize ||
                BitConverter.ToInt32(buffer, ProtocolOffset) != ProtocolNvme ||
                BitConverter.ToInt32(buffer, ProtocolOffset + 4) != DataTypeIdentify ||
                BitConverter.ToInt32(buffer, ProtocolOffset + 8) != identifyCode)
                return null;
            uint offset = BitConverter.ToUInt32(buffer, DataOffset);
            uint length = BitConverter.ToUInt32(buffer, DataLength);
            if (offset < ProtocolSize || length < IdentifySize || (ulong)ProtocolOffset + offset + length > (uint)returned)
                return null;

            payload = ProtocolOffset + (int)offset;
            return buffer;
        }

        private static void SetInt32(byte[] buffer, int offset, int value)
        {
            Array.Copy(BitConverter.GetBytes(value), 0, buffer, offset, sizeof(int));
        }

        private static string Identifier(byte[] bytes, int offset, int length)
        {
            bool anyNonzero = false;
            for (int i = offset; i < offset + length; i++)
                anyNonzero |= bytes[i] != 0;
            return anyNonzero ? BitConverter.ToString(bytes, offset, length).Replace("-", "") : null;
        }

        [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr securityAttributes,
            uint creation, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DeviceIoControl(SafeFileHandle handle, uint code, byte[] input, int inputLength,
            [Out] byte[] output, int outputLength, out int bytesReturned, IntPtr overlapped);
    }
}

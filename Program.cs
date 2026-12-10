using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Web.Script.Serialization;

namespace WindowsDeviceSnapshot
{
    internal static class Program
    {
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);

        private static int Main(string[] args)
        {
            if (args.Length == 0 && !Console.IsInputRedirected || args.Length == 1 && args[0] == "--menu")
                return Menu();

            try
            {
                switch (args.FirstOrDefault())
                {
                    case "capture" when args.Length >= 2 && args.Length <= 4:
                        var options = args.Skip(2).ToArray();
                        if (options.Distinct().Count() != options.Length ||
                            options.Any(option => option != "--include-identifiers" && option != "--include-apps"))
                            return Usage(2);
                        bool full = options.Contains("--include-identifiers");
                        var snapshot = WindowsCollector.Capture(options.Contains("--include-apps"));
                        Write(args[1], full ? snapshot : snapshot.ForSharing());
                        Console.WriteLine(full ? "Saved private snapshot. Keep this file local." : "Saved redacted snapshot.");
                        return 0;
                    case "share" when args.Length == 3:
                        Write(args[2], Read(args[1]).ForSharing());
                        Console.WriteLine("Saved redacted snapshot.");
                        return 0;
                    case "compare" when args.Length == 3 || args.Length == 4 && args[3] == "--show-values":
                        var before = Read(args[1]);
                        if (before.Redacted)
                            return PrivateComparisonRequired();
                        var after = args[2] == "--current"
                            ? CaptureCurrent(before)
                            : Read(args[2]);
                        return Compare(before, after, args.Length == 4);
                    case "--help":
                    case "-h":
                        return Usage(0);
                    default:
                        return Usage(2);
                }
            }
            catch (Exception error) when (IsCommandError(error))
            {
                PrintCommandError(error);
                return 2;
            }
        }

        private static bool IsCommandError(Exception error)
        {
            return error is IOException || error is UnauthorizedAccessException ||
                   error is ArgumentException || error is InvalidOperationException;
        }

        private static void PrintCommandError(Exception error)
        {
            Console.Error.WriteLine("Unable to complete the command (" + error.GetType().Name + "). Check paths, permissions and snapshot format.");
        }

        private static int Menu()
        {
            Console.WriteLine("Windows Device Snapshot");
            Snapshot current = null;
            try { current = ScanAndSummarize(); }
            catch (Exception error) when (IsCommandError(error)) { PrintCommandError(error); }

            while (true)
            {
                Console.WriteLine();
                Console.WriteLine("1. Rescan and show summary");
                Console.WriteLine("2. Save a private snapshot");
                Console.WriteLine("3. Compare a saved snapshot with this PC");
                Console.WriteLine("4. Command-line help");
                Console.WriteLine("5. Exit");
                Console.Write("Choose 1-5: ");
                string choice = Console.ReadLine();
                if (choice == null || choice.Trim() == "5")
                    return 0;

                try
                {
                    switch (choice.Trim())
                    {
                        case "1":
                            current = ScanAndSummarize();
                            break;
                        case "2":
                            var output = ReadMenuPath("New file path (.snapshot.json), or Enter to go back: ");
                            if (output == null)
                                break;
                            if (current == null)
                                current = ScanAndSummarize();
                            Write(output, current);
                            Console.WriteLine("Saved private snapshot. Keep this file local.");
                            break;
                        case "3":
                            var input = ReadMenuPath("Saved private snapshot path, or Enter to go back: ");
                            if (input == null)
                                break;
                            var before = Read(input);
                            if (before.Redacted)
                            {
                                PrivateComparisonRequired();
                                break;
                            }
                            Console.Write("Show private values in this window? [y/N]: ");
                            string confirmation = Console.ReadLine();
                            if (confirmation == null)
                                return 0;
                            Console.WriteLine("Reading this PC...");
                            Compare(before, CaptureCurrent(before), confirmation.Trim().Equals("y", StringComparison.OrdinalIgnoreCase));
                            break;
                        case "4":
                            Usage(0);
                            break;
                        default:
                            Console.WriteLine("Enter a number from 1 to 5.");
                            break;
                    }
                }
                catch (Exception error) when (IsCommandError(error)) { PrintCommandError(error); }
            }
        }

        private static string ReadMenuPath(string prompt)
        {
            Console.Write(prompt);
            string path = Console.ReadLine()?.Trim();
            if (string.IsNullOrEmpty(path))
                return null;
            if (path.Length >= 2 && path[0] == '"' && path[path.Length - 1] == '"')
                path = path.Substring(1, path.Length - 2);
            return string.IsNullOrWhiteSpace(path) ? null : path;
        }

        private static Snapshot ScanAndSummarize()
        {
            Console.WriteLine("Reading this PC...");
            var snapshot = WindowsCollector.Capture(false);
            foreach (var group in snapshot.Records.GroupBy(record => record.Group))
            {
                var statuses = group.GroupBy(record => record.Status)
                    .Select(status => status.Key + "=" + status.Count().ToString(CultureInfo.InvariantCulture));
                Console.WriteLine(group.Key + ": " + string.Join(", ", statuses));
            }
            return snapshot;
        }

        private static Snapshot CaptureCurrent(Snapshot baseline)
        {
            return WindowsCollector.Capture(baseline.Records.Any(row => row.Group == "App" && row.Status != "not collected"));
        }

        private static int Usage(int code)
        {
            Console.WriteLine("DeviceSnapshot [--menu]  Opens the numbered menu in a console.");
            Console.WriteLine("DeviceSnapshot capture OUTPUT [--include-identifiers] [--include-apps]");
            Console.WriteLine("DeviceSnapshot compare BEFORE (AFTER | --current) [--show-values]");
            Console.WriteLine("DeviceSnapshot share INPUT OUTPUT");
            return code;
        }

        private static Snapshot Read(string path)
        {
            using (var stream = File.OpenRead(path))
            {
                if (stream.Length > Json.MaxJsonLength)
                    throw new InvalidDataException("Snapshot is too large.");
                using (var reader = new StreamReader(stream, Utf8, true))
                {
                    var snapshot = Json.Deserialize<Snapshot>(reader.ReadToEnd());
                    if (snapshot == null || snapshot.Version != 1 || snapshot.Records == null ||
                        snapshot.Records.Any(row => row == null || row.Fields == null))
                        throw new InvalidDataException("Unsupported snapshot.");
                    return snapshot;
                }
            }
        }

        private static void Write(string path, Snapshot snapshot)
        {
            byte[] bytes = Utf8.GetBytes(Json.Serialize(snapshot) + Environment.NewLine);
            string target = Path.GetFullPath(path);
            string temporary = Path.Combine(Path.GetDirectoryName(target), Guid.NewGuid().ToString("N") + ".snapshot.json.tmp");
            bool created = false;
            try
            {
                using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    created = true;
                    stream.Write(bytes, 0, bytes.Length);
                }
                File.Move(temporary, target);
            }
            finally
            {
                if (created && File.Exists(temporary))
                    File.Delete(temporary);
            }
        }

        private static int PrivateComparisonRequired()
        {
            Console.Error.WriteLine("Comparison requires a private baseline. Saved snapshots must be made with --include-identifiers.");
            return 2;
        }

        private static int Compare(Snapshot before, Snapshot after, bool showValues)
        {
            if (after.Redacted)
                return PrivateComparisonRequired();

            var result = new SortedDictionary<string, int>(StringComparer.Ordinal);
            foreach (var group in Snapshot.Groups)
            {
                var oldRows = before.Records.Where(row => row.Group == group).ToArray();
                var newRows = after.Records.Where(row => row.Group == group).ToArray();
                if (oldRows.Length + newRows.Length == 0)
                    continue;
                var sharedInstances = group == "Network" ? SharedNetworkInstances(oldRows, newRows) : null;
                string Key(Observation row) => ComparisonKey(row, sharedInstances);
                var oldKeys = oldRows.ToLookup(Key, StringComparer.OrdinalIgnoreCase);
                var newKeys = newRows.ToLookup(Key, StringComparer.OrdinalIgnoreCase);
                bool incompleteGroup = oldRows.Concat(newRows).Any(row => row.Status != "ok" || Key(row) == null);
                int number = 0;
                foreach (var key in oldKeys.Select(entry => entry.Key).Union(newKeys.Select(entry => entry.Key), StringComparer.OrdinalIgnoreCase))
                {
                    var left = oldKeys[key].ToArray();
                    var right = newKeys[key].ToArray();
                    string prefix = group + " #" + ++number;
                    if (string.IsNullOrWhiteSpace(key) || left.Length > 1 || right.Length > 1 ||
                        left.Concat(right).Any(row => row.Status != "ok") ||
                        incompleteGroup && (left.Length == 0 || right.Length == 0))
                    {
                        Report(prefix, "not compared", result);
                        continue;
                    }
                    if (left.Length == 0 || right.Length == 0)
                    {
                        Report(prefix, left.Length == 0 ? "added" : "removed", result);
                        if (showValues)
                            PrintRecordValues(left.Length == 0 ? right[0] : left[0]);
                        continue;
                    }

                    foreach (string field in left[0].Fields.Keys.Union(right[0].Fields.Keys).Where(Snapshot.FieldNames.Contains))
                    {
                        left[0].Fields.TryGetValue(field, out string oldValue);
                        right[0].Fields.TryGetValue(field, out string newValue);
                        string status = string.IsNullOrWhiteSpace(oldValue) || string.IsNullOrWhiteSpace(newValue)
                            ? "not compared"
                            : string.Equals(oldValue, newValue, StringComparison.Ordinal) ? "unchanged" : "changed";
                        string detail = showValues && status == "changed"
                            ? FormatValue(oldValue) + " -> " + FormatValue(newValue) : null;
                        Report(prefix + " " + field, status, result, detail);
                    }
                }
            }

            Console.WriteLine("Summary: " + string.Join(", ", result.Select(pair => pair.Key + "=" + pair.Value)));
            return 0;
        }

        private static HashSet<string> SharedNetworkInstances(Observation[] oldRows, Observation[] newRows)
        {
            // Prefer the Windows device instance when both snapshots identify it unambiguously.
            // Keeping existing keys as a fallback also supports older captures without an instance ID.
            var oldIds = oldRows.Select(InstanceId).Where(id => id != null).ToLookup(id => id, StringComparer.OrdinalIgnoreCase);
            var newIds = newRows.Select(InstanceId).Where(id => id != null).ToLookup(id => id, StringComparer.OrdinalIgnoreCase);
            return new HashSet<string>(oldIds.Where(group => group.Count() == 1 && newIds[group.Key].Count() == 1)
                .Select(group => group.Key), StringComparer.OrdinalIgnoreCase);
        }

        private static string InstanceId(Observation row)
        {
            return row.Status == "ok" && row.Fields.TryGetValue("InstanceId", out string value) &&
                !string.IsNullOrWhiteSpace(value) ? value : null;
        }

        private static string ComparisonKey(Observation row, HashSet<string> sharedInstances)
        {
            string instanceId = sharedInstances == null ? null : InstanceId(row);
            if (instanceId != null && sharedInstances.Contains(instanceId))
                return "instance:" + instanceId;
            return string.IsNullOrWhiteSpace(row.Key) ? null : "key:" + row.Key;
        }

        private static void PrintRecordValues(Observation record)
        {
            foreach (var field in record.Fields.Where(pair => Snapshot.FieldNames.Contains(pair.Key) &&
                                                              !string.IsNullOrWhiteSpace(pair.Value)))
                Console.WriteLine("  " + field.Key + ": " + FormatValue(field.Value));
        }

        private static string FormatValue(string value)
        {
            var escaped = new StringBuilder();
            foreach (char character in value)
            {
                // Treat device and registry strings as data, including terminal and bidi controls.
                var category = char.GetUnicodeCategory(character);
                if (char.IsControl(character) || category == UnicodeCategory.Format ||
                    category == UnicodeCategory.LineSeparator || category == UnicodeCategory.ParagraphSeparator)
                    escaped.Append("\\u").Append(((int)character).ToString("X4", CultureInfo.InvariantCulture));
                else if (character == '"' || character == '\\')
                    escaped.Append('\\').Append(character);
                else
                    escaped.Append(character);
            }
            return "\"" + escaped + "\"";
        }

        private static void Report(string field, string status, IDictionary<string, int> totals, string detail = null)
        {
            totals.TryGetValue(status, out int count);
            totals[status] = count + 1;
            if (status != "unchanged")
                Console.WriteLine(field + ": " + status + (detail == null ? "" : " " + detail));
        }
    }
}

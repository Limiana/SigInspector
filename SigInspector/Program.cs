using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.RegularExpressions;
using TextCopy;

namespace SigInspector;

internal class Program
{
    private static readonly Regex SignatureRegex = new(
    "\"([A-Fa-f0-9?]{2}(?: [A-Fa-f0-9?]{2})+)\"",
    RegexOptions.Compiled);

    private static readonly ConcurrentDictionary<string, ConcurrentBag<(string filePath, int lineNumber)>> signatureLocations = new();
    private static readonly ConcurrentDictionary<string, bool> validationResults = new();

    private static int filesScanned = 0;
    private static int signaturesFound = 0;
    private static int signaturesValidated = 0;
    private static int blacklistedCount = 0;
    private static Dictionary<int, (string signature, string file, int line)> invalidEntryMap
    = new();


    static void Main()
    {
        var config = LoadConfig();

        if(string.IsNullOrWhiteSpace(config.ExecutablePath) || !File.Exists(config.ExecutablePath))
        {
            config.ExecutablePath = GetExecutablePath(config);
            SaveConfig(config);
        }

        SigScanner.LoadExecutable(config.ExecutablePath);

        string scanFolder = GetScanFolder();

        while(true)
        {
            RunScan(scanFolder, config);

            Console.WriteLine("\nPress ENTER to re-scan, SPACE to choose new folder, V to toggle valid output, B to blacklist invalid signature...");
            Console.WriteLine("Or press a number key (1–9) to copy that invalid signature to clipboard.");

            if(blacklistedCount > 0)
            {
                Console.WriteLine($"(Note: {blacklistedCount} blacklisted entries were hidden. Press P to purge blacklist.)");
            }
            while(true)
            {
                var key = Console.ReadKey(true).Key;
                if(key == ConsoleKey.Enter)
                {
                    Console.Clear();
                    break;
                }
                else if(key == ConsoleKey.Spacebar)
                {
                    scanFolder = GetScanFolder();
                    Console.Clear();
                    break;
                }
                else if(key == ConsoleKey.V)
                {
                    config.ShowValidSignatures = !config.ShowValidSignatures;
                    SaveConfig(config);
                    Console.WriteLine($"Valid signature output is now {(config.ShowValidSignatures ? "ENABLED" : "DISABLED")}");
                }
                else if(key == ConsoleKey.B)
                {
                    Console.Write("Enter entry number to blacklist: ");
                    var input = Console.ReadLine();
                    if(int.TryParse(input, out int number) && invalidEntryMap.TryGetValue(number, out var entry))
                    {
                        var bl = new BlacklistedEntry { FilePath = entry.file, Signature = entry.signature };
                        if(!config.Blacklist.Contains(bl))
                        {
                            config.Blacklist.Add(bl);
                            SaveConfig(config);
                            Console.WriteLine("Blacklisted.");
                        }
                        else
                        {
                            Console.WriteLine("Already blacklisted.");
                        }
                    }
                    else
                    {
                        Console.WriteLine("Invalid number.");
                    }
                }
                else if(key == ConsoleKey.P)
                {
                    Console.Write("Are you sure you want to purge all blacklist entries? (y/n): ");
                    var confirm = Console.ReadLine();
                    if(confirm?.ToLowerInvariant() == "y")
                    {
                        config.Blacklist.Clear();
                        SaveConfig(config);
                        Console.WriteLine("Blacklist purged.");
                    }
                }
                else if((key >= ConsoleKey.D1 && key <= ConsoleKey.D9) ||
                        (key >= ConsoleKey.NumPad1 && key <= ConsoleKey.NumPad9))
                {
                    int number = key >= ConsoleKey.D1 && key <= ConsoleKey.D9
                        ? key - ConsoleKey.D0
                        : key - ConsoleKey.NumPad0;

                    if(invalidEntryMap.TryGetValue(number, out var entry))
                    {
                        try
                        {
                            TextCopy.ClipboardService.SetText(entry.signature);
                            Console.WriteLine($"Signature [{number}] copied to clipboard.");
                        }
                        catch
                        {
                            Console.WriteLine("Failed to copy to clipboard.");
                        }
                    }
                    else
                    {
                        Console.WriteLine("Invalid number.");
                    }
                }
            }
        }
    }

    private static string GetScanFolder()
    {
        while(true)
        {
            Console.Write("Enter path to folder to scan for .cs files: ");
            var input = Console.ReadLine()?.Trim().Trim('"');

            if(!string.IsNullOrWhiteSpace(input) && Directory.Exists(input))
            {
                return input;
            }

            Console.WriteLine("Invalid folder path.");
        }
    }

    private static void RunScan(string scanFolder, Config config)
    {
        var blacklistSet = config.Blacklist.ToHashSet();
        invalidEntryMap.Clear();    
        int entryCounter = 1;
        blacklistedCount = 0;

        var signatureLocations = new ConcurrentDictionary<string, ConcurrentBag<(string filePath, int lineNumber)>>();
        var validationResults = new ConcurrentDictionary<string, bool>();

        var filesScanned = 0;
        var signaturesFound = 0;
        var signaturesValidated = 0;

        var csFiles = GetAllCsFiles(scanFolder).ToArray();

        Console.WriteLine($"Scanning {csFiles.Length} files...");

        Parallel.ForEach(csFiles, filePath =>
        {
            try
            {
                var lines = File.ReadAllLines(filePath);

                for(var i = 0; i < lines.Length; i++)
                {
                    var matches = SignatureRegex.Matches(lines[i]);
                    foreach(Match match in matches)
                    {
                        var signature = match.Groups[1].Value.ToUpperInvariant();

                        if(IsAllWildcards(signature))
                        {
                            continue;
                        }

                        var bag = signatureLocations.GetOrAdd(signature, _ => []);
                        bag.Add((filePath, i + 1));

                        Interlocked.Increment(ref signaturesFound);
                    }
                }

                Interlocked.Increment(ref filesScanned);
                ShowProgress(filesScanned, signaturesFound, signaturesValidated);
            }
            catch(Exception ex)
            {
                Console.WriteLine($"Error reading {filePath}: {ex.Message}");
            }
        });

        Console.WriteLine("Validating signatures...");

        Parallel.ForEach(signatureLocations.Keys, signature =>
        {
            var results = SigScanner.ScanAllText(signature);
            validationResults[signature] = results.Length == 1;

            Interlocked.Increment(ref signaturesValidated);
            ShowProgress(filesScanned, signaturesFound, signaturesValidated);
        });

        Console.WriteLine();

        var invalid = new List<string>();
        var valid = new List<string>();

        foreach(var kvp in validationResults)
        {
            if(kvp.Value)
            {
                valid.Add(kvp.Key);
            }
            else
            {
                invalid.Add(kvp.Key);
            }
        }

        Console.WriteLine("\n=== Invalid Signatures ===");

        foreach(var sig in invalid)
        {
            if(!signatureLocations.TryGetValue(sig, out var locations))
            {
                continue;
            }

            var grouped = locations
                .GroupBy(x => x.filePath)
                .OrderBy(g => g.Key);

            bool anyShown = false;

            foreach(var group in grouped)
            {
                foreach(var (file, line) in group.OrderBy(x => x.lineNumber))
                {
                    var entry = new BlacklistedEntry { FilePath = file, Signature = sig };


                    if(blacklistSet.Contains(entry))
                    {
                        blacklistedCount++;
                        continue;
                    }

                    if(!anyShown)
                    {
                        Console.WriteLine(sig);
                        anyShown = true;
                    }

                    Console.WriteLine($"  [{entryCounter}] at {file} (line {line})");
                    invalidEntryMap[entryCounter++] = (sig, file, line);
                }
            }
        }

        if(config.ShowValidSignatures)
        {
            Console.WriteLine("\n=== Valid Signatures ===");

            foreach(var sig in valid)
            {
                Console.WriteLine(sig);

                if(signatureLocations.TryGetValue(sig, out var locations))
                {
                    foreach(var group in locations.GroupBy(x => x.filePath).OrderBy(g => g.Key))
                    {
                        foreach(var (file, line) in group.OrderBy(x => x.lineNumber))
                        {
                            Console.WriteLine($"  at {file} (line {line})");
                        }
                    }
                }
            }
        }
    }

    private static bool IsAllWildcards(string signature)
    {
        var tokens = signature.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        foreach(var token in tokens)
        {
            if(token != "??")
            {
                return false;
            }
        }
        return true;
    }

    private static void ShowProgress(int filesScanned, int sigsFound, int sigsValidated)
    {
        Console.Write($"\rFiles: {filesScanned} | Signatures found: {sigsFound} | Validated: {sigsValidated}");
    }

    private static string GetExecutablePath(Config config)
    {
        if(!string.IsNullOrWhiteSpace(config.ExecutablePath) && IsValidExe(config.ExecutablePath))
        {
            Console.WriteLine($"Using previously saved exe: {config.ExecutablePath}");
            return config.ExecutablePath!;
        }

        while(true)
        {
            Console.Write("Enter path to exe file: ");
            var input = Console.ReadLine()?.Trim().Trim('"');

            if(!string.IsNullOrWhiteSpace(input) && IsValidExe(input))
            {
                config.ExecutablePath = input;
                SaveConfig(config);
                return input;
            }

            Console.WriteLine("Invalid path. Make sure it's an existing .exe file.");
        }
    }

    private static bool IsValidExe(string path)
    {
        return File.Exists(path) && Path.GetExtension(path).Equals(".exe", StringComparison.OrdinalIgnoreCase);
    }

    private static IEnumerable<string> GetAllCsFiles(string root)
    {
        var stack = new Stack<string>();
        stack.Push(root);

        while(stack.Count > 0)
        {
            var current = stack.Pop();

            if(Path.GetFileName(current).Equals("FFXIVClientStructs", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var files = Array.Empty<string>();
            var subdirs = Array.Empty<string>();

            try
            {
                files = Directory.GetFiles(current, "*.cs");
                subdirs = Directory.GetDirectories(current);
            }
            catch(Exception ex)
            {
                Console.WriteLine($"Error accessing directory '{current}': {ex.Message}");
            }

            foreach(var file in files)
            {
                yield return file;
            }

            foreach(var dir in subdirs)
            {
                stack.Push(dir);
            }
        }
    }

    const string ConfigFileName = "sigscanner_config.json";

    static Config LoadConfig()
    {
        if(File.Exists(ConfigFileName))
        {
            try
            {
                var json = File.ReadAllText(ConfigFileName);
                return JsonSerializer.Deserialize<Config>(json) ?? new Config();
            }
            catch { }
        }

        return new Config();
    }

    static void SaveConfig(Config config)
    {
        var json = JsonSerializer.Serialize(config, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(ConfigFileName, json);
    }
}

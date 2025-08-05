using System.Collections.Concurrent;
using System.Text.RegularExpressions;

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

    private static void Main()
    {
        var exePath = GetExecutablePath();
        SigScanner.LoadExecutable(exePath);

        var scanFolder = GetScanFolder();

        while(true)
        {
            RunScan(scanFolder);

            Console.WriteLine("\nPress ENTER to re-scan...");
            while(Console.ReadKey(true).Key != ConsoleKey.Enter) { }

            Console.Clear();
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

    private static void RunScan(string scanFolder)
    {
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
            Console.WriteLine(sig);
            foreach(var (file, line) in signatureLocations[sig])
            {
                Console.WriteLine($"  at {file} (line {line})");
            }
        }
        /*
        Console.WriteLine("\n=== Valid Signatures ===");
        foreach(var sig in valid)
        {
            Console.WriteLine(sig);
            foreach(var (file, line) in signatureLocations[sig])
            {
                Console.WriteLine($"  at {file} (line {line})");
            }
        }
        */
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

    private static string GetExecutablePath()
    {
        const string configFile = "sigscanner_target.txt";

        if(File.Exists(configFile))
        {
            var savedPath = File.ReadAllText(configFile).Trim().Trim('"');

            if(IsValidExe(savedPath))
            {
                Console.WriteLine($"Using previously saved exe: {savedPath}");
                return savedPath;
            }
        }

        while(true)
        {
            Console.Write("Enter path to exe file: ");
            var input = Console.ReadLine()?.Trim().Trim('"');

            if(!string.IsNullOrWhiteSpace(input) && IsValidExe(input))
            {
                File.WriteAllText(configFile, input);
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
}

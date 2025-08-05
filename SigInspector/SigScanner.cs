using System.Text;

internal static class SigScanner
{
    private static byte[] _executableBytes;
    private static int _textSectionRva;
    private static int _textSectionOffset;
    private static int _textSectionSize;

    public static void LoadExecutable(string path)
    {
        _executableBytes = File.ReadAllBytes(path);
        ParsePEHeader();
    }

    public static nint[] ScanAllText(string signature)
    {
        var (pattern, mask) = ParseSignature(signature);
        var results = new List<nint>();
        var limit = _textSectionOffset + _textSectionSize - pattern.Length;

        for(var i = _textSectionOffset; i <= limit; i++)
        {
            if(IsMatch(_executableBytes, i, pattern, mask))
            {
                results.Add(i);
            }
        }

        return results.ToArray();
    }

    private static (byte[] pattern, bool[] mask) ParseSignature(string sig)
    {
        var tokens = sig.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var pattern = new byte[tokens.Length];
        var mask = new bool[tokens.Length];

        for(var i = 0; i < tokens.Length; i++)
        {
            if(tokens[i] == "??")
            {
                mask[i] = false; // wildcard
                pattern[i] = 0;
            }
            else
            {
                mask[i] = true;
                pattern[i] = Convert.ToByte(tokens[i], 16);
            }
        }

        return (pattern, mask);
    }

    private static bool IsMatch(byte[] data, int offset, byte[] pattern, bool[] mask)
    {
        for(var i = 0; i < pattern.Length; i++)
        {
            if(mask[i] && data[offset + i] != pattern[i])
            {
                return false;
            }
        }

        return true;
    }

    private static void ParsePEHeader()
    {
        var peHeaderOffset = BitConverter.ToInt32(_executableBytes, 0x3C);
        int numberOfSections = BitConverter.ToInt16(_executableBytes, peHeaderOffset + 6);
        int optionalHeaderSize = BitConverter.ToInt16(_executableBytes, peHeaderOffset + 20);
        var sectionTableOffset = peHeaderOffset + 24 + optionalHeaderSize;

        for(var i = 0; i < numberOfSections; i++)
        {
            var offset = sectionTableOffset + (40 * i);
            var name = Encoding.UTF8.GetString(_executableBytes, offset, 8).TrimEnd('\0');

            if(name == ".text")
            {
                var virtualSize = BitConverter.ToInt32(_executableBytes, offset + 8);
                var virtualAddress = BitConverter.ToInt32(_executableBytes, offset + 12);
                var rawSize = BitConverter.ToInt32(_executableBytes, offset + 16);
                var rawPointer = BitConverter.ToInt32(_executableBytes, offset + 20);

                _textSectionRva = virtualAddress;
                _textSectionOffset = rawPointer;
                _textSectionSize = rawSize;
                return;
            }
        }

        throw new Exception(".text section not found");
    }
}
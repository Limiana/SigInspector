namespace SigInspector;

public class BlacklistedEntry
{
    public string FilePath { get; set; } = "";
    public string Signature { get; set; } = "";

    public override bool Equals(object? obj)
    {
        return obj is BlacklistedEntry other &&
            FilePath.Equals(other.FilePath, StringComparison.OrdinalIgnoreCase) &&
            Signature == other.Signature;
    }

    public override int GetHashCode() =>
        HashCode.Combine(FilePath.ToLowerInvariant(), Signature);
}
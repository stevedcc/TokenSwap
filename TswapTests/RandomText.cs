namespace TswapTests;

/// <summary>Random text for the property tests of redaction and scanning.</summary>
internal static class RandomText
{
    /// <summary><paramref name="length"/> characters of <paramref name="alphabet"/>, one <see cref="Random.Next(int)"/> each, in order.</summary>
    public static string RandomString(Random rng, int length, string alphabet)
    {
        var chars = new char[length];
        for (var i = 0; i < length; i++)
            chars[i] = alphabet[rng.Next(alphabet.Length)];
        return new string(chars);
    }
}

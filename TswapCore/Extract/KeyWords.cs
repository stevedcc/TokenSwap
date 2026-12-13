using System.Text;

namespace TswapCore.Extract;

/// <summary>Brief T72b (#171), D3: a key's words, the last key, and K, the key-name rule.</summary>
public static class KeyWords
{
    /// <summary>D3's single built-in words.</summary>
    public static readonly IReadOnlyList<string> BuiltInWords =
    [
        "password", "passwd", "pwd", "pass", "passphrase", "passcode", "pin", "secret", "token", "apikey", "credential",
        "credentials", "dsn", "auth", "otp", "totp", "hotp", "cvv", "cvc", "authorization",
    ];

    /// <summary>D3's built-in pairs, written with one space.</summary>
    public static readonly IReadOnlyList<string> BuiltInPairs =
    [
        "api key", "access key", "secret key", "private key", "client secret", "connection string", "verification code",
        "recovery code", "recovery codes", "backup code", "backup codes", "mfa code", "sms code", "security code",
        // Brief B5b (#557), item 6: kubeconfig's client-key-data (public-key-data hits too, accepted, fail-closed).
        "key data",
    ];

    /// <summary>Brief B3a (#171), D6: the built-in words that make a new secret's <c>kind</c> <c>password</c>.</summary>
    private static readonly string[] PasswordWords = ["password", "passwd", "pwd", "pass", "passphrase", "passcode"];

    /// <summary>Brief B3a (#171), D6: the last key's words hold a built-in password word (a pair name never counts).</summary>
    public static bool IsPasswordWord(IReadOnlyList<string> lastKeyWords) => lastKeyWords.Any(w => PasswordWords.Contains(w));

    /// <summary>
    /// D3's words: split at every character that is not a letter or digit, and inside a run at lower-to-upper, at an
    /// upper-case letter followed by a lower-case one after an upper-case one, and at letter-digit changes; each word
    /// lower-cased with <see cref="string.ToLowerInvariant"/>.
    /// </summary>
    public static IReadOnlyList<string> Words(string key)
    {
        var runes = key.EnumerateRunes().ToArray();
        var words = new List<string>();
        var current = new StringBuilder();
        void Flush()
        {
            if (current.Length > 0)
                words.Add(current.ToString().ToLowerInvariant());
            current.Clear();
        }
        for (var i = 0; i < runes.Length; i++)
        {
            var r = runes[i];
            var isLetter = Rune.IsLetter(r);
            if (!isLetter && !Rune.IsDigit(r))
            {
                Flush();
                continue;
            }
            if (current.Length > 0)
            {
                var prev = runes[i - 1];
                var prevLetter = Rune.IsLetter(prev);
                var split =
                    (Rune.IsLower(prev) && Rune.IsUpper(r))
                    || (prevLetter != isLetter)
                    || (Rune.IsUpper(prev) && Rune.IsUpper(r) && i + 1 < runes.Length && Rune.IsLower(runes[i + 1]));
                if (split)
                    Flush();
            }
            current.Append(r.ToString());
        }
        Flush();
        return words;
    }

    /// <summary>
    /// D3's last key: the last <see cref="KeySegment.Text"/> of the path, indices skipped; null when the last non-index
    /// segment is complex, an alias or undecodable, or there is none.
    /// </summary>
    public static string? LastKey(KeyPath path)
    {
        for (var node = path; node.Segment is { } segment; node = node.Parent!)
        {
            if (segment.Index is not null)
                continue;
            return segment.Text;
        }
        return null;
    }

    /// <summary>
    /// K: a word, or two consecutive words, equals an entry, or an entry with one `s` added to its last word.
    /// <paramref name="extra"/> holds the rules files' <c>key_words</c> (one word, or a pair with one space).
    /// </summary>
    public static bool Hits(IReadOnlyList<string> words, IReadOnlyCollection<string> extra)
    {
        for (var i = 0; i < words.Count; i++)
        {
            if (IsEntry(words[i], extra))
                return true;
            if (i + 1 < words.Count && IsEntry(words[i] + " " + words[i + 1], extra))
                return true;
        }
        return false;
    }

    private static bool IsEntry(string candidate, IReadOnlyCollection<string> extra)
    {
        if (Matches(candidate, extra))
            return true;
        return candidate.EndsWith('s') && Matches(candidate[..^1], extra);
    }

    private static bool Matches(string candidate, IReadOnlyCollection<string> extra) =>
        BuiltInWords.Contains(candidate) || BuiltInPairs.Contains(candidate) || extra.Contains(candidate);

    /// <summary>Whether a word of <paramref name="words"/>, or two consecutive words, equals one of <paramref name="entries"/>.</summary>
    public static bool HasWordOrPair(IReadOnlyList<string> words, IReadOnlyCollection<string> entries)
    {
        for (var i = 0; i < words.Count; i++)
        {
            if (entries.Contains(words[i]))
                return true;
            if (i + 1 < words.Count && entries.Contains(words[i] + " " + words[i + 1]))
                return true;
        }
        return false;
    }
}

namespace SecretLocator.Tests.Yaml;

/// <summary>
/// Brief T73 Task 3 (#171): the examples D9's resolvers are tested against, verbatim from their pages (checked against
/// the pages on 2026-12-06). No example value is typed anywhere else.
/// </summary>
internal static class YamlSpecExamples
{
    // https://yaml.org/type/int.html, Example 1.
    public const string Int = """
        canonical: 685230
        decimal: +685_230
        octal: 02472256
        hexadecimal: 0x_0A_74_AE
        binary: 0b1010_0111_0100_1010_1110
        sexagesimal: 190:20:30
        """;

    // https://yaml.org/type/float.html, Example 1 (the key 'exponentioal' is the page's spelling).
    public const string Float = """
        canonical: 6.8523015e+5
        exponentioal: 685.230_15e+03
        fixed: 685_230.15
        sexagesimal: 190:20:30.15
        negative infinity: -.inf
        not a number: .NaN
        """;

    // https://yaml.org/type/timestamp.html, Example 1.
    public const string Timestamp = """
        canonical:        2001-12-15T02:59:43.1Z
        valid iso8601:    2001-12-14t21:59:43.10-05:00
        space separated:  2001-12-14 21:59:43.10 -5
        no time zone (Z): 2001-12-15 2:59:43.10
        date (00:00:00Z): 2002-12-14
        """;

    // https://yaml.org/type/bool.html, Example 1.
    public const string Bool = """
        canonical: y
        answer: NO
        logical: True
        option: on
        """;

    // https://yaml.org/type/null.html, Example 1: the page's three documents.
    public const string Null = """
        # A document may be null.
        ---
        ---
        # This mapping has four keys,
        # one has a value.
        empty:
        canonical: ~
        english: null
        ~: null key
        ---
        # This sequence has five
        # entries, two have values.
        sparse:
          - ~
          - 2nd entry
          -
          - 4th entry
          - Null
        """;

    // https://yaml.org/type/merge.html, Example 1.
    public const string Merge = """
        ---
        - &CENTER { x: 1, y: 2 }
        - &LEFT { x: 0, y: 2 }
        - &BIG { r: 10 }
        - &SMALL { r: 1 }

        # All the following maps are equal:

        - # Explicit keys
          x: 1
          y: 2
          r: 10
          label: center/big

        - # Merge one map
          << : *CENTER
          r: 10
          label: center/big

        - # Merge multiple maps
          << : [ *CENTER, *BIG ]
          label: center/big

        - # Override
          << : [ *BIG, *LEFT, *SMALL ]
          x: 1
          label: center/big
        """;

    // https://yaml.org/type/value.html, Example 1.
    public const string Value = """
        ---     # Old schema
        link with:
          - library1.dll
          - library2.dll
        ---     # New schema
        link with:
          - = : library1.dll
            version: 1.2
          - = : library2.dll
            version: 2.3
        """;

    // https://yaml.org/spec/1.2.2/, section 10.3.2, Example 10.9 "Core Tag Resolution".
    public const string Core = """
        A null: null
        Also a null: # Empty
        Not a null: ""
        Booleans: [ true, True, false, FALSE ]
        Integers: [ 0, 0o7, 0x3A, -19 ]
        Floats: [
          0., -0.0, .5, +12e03, -2E+05 ]
        Also floats: [
          .inf, -.Inf, +.INF, .NAN ]
        """;
}

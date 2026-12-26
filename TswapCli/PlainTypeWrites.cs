using SecretLocator.Yaml;
using TswapCore;
using TswapCore.Fields;
using TswapCore.Markers;

namespace TswapCli;

/// <summary>
/// Brief T73 (#171, D9): the plain-type field on the commands that write a value. <c>create</c> and <c>rotate</c> generate
/// by type; <c>ingest --rotate</c>, <c>add</c>, <c>import</c> and <c>restore</c> store anyway and warn when the new value
/// can't be written unquoted as that type. Messages name the secret and the field's value only, never the value.
/// </summary>
internal static class PlainTypeWrites
{
    /// <summary>The live plain-type field stored for <paramref name="name"/>, or null.</summary>
    public static string? Stored(VaultWriter writer, string name) =>
        writer.Fields(name)?.Get(FieldRules.PlainTypeField) is { Deleted: false, Value: { } value } ? value : null;

    /// <summary>This call's edit when there is one (an unset means none), else the stored field.</summary>
    public static string? Effective(ValueCommandFields fields, VaultWriter writer, string name) =>
        fields.Edit(FieldRules.PlainTypeField) is { } edit ? edit.Value : Stored(writer, name);

    public static string Warning(string name, string plainType) =>
        $"Warning: '{name}' has plain-type {plainType}; the new value can't be written unquoted as that type, so " +
        $"'{name}:plain' markers won't fill until the value or the field is changed.";

    /// <summary>After the commit: the warning, when <paramref name="plainType"/> is set and valid and the value doesn't fit it.</summary>
    public static void WarnIfNotFitting(CommandContext ctx, string name, string? plainType, string value)
    {
        if (plainType is not null && YamlTypes.TryParsePlainType(plainType, out _, out _) && !PlainFit.FitsPlain(value, plainType))
            ctx.Console.Error.WriteLine(Warning(name, plainType));
    }

    /// <summary>A stored plain-type tswap can't read (a merge copies fields unchecked).</summary>
    public static TswapException Unreadable(string name, string plainType) =>
        new($"'{name}' has the field plain-type '{FieldRules.Escape(plainType)}', which tswap can't read; fix it with " +
            $"'tswap field set {name} plain-type=…' or remove it with 'tswap field unset {name} plain-type'.");
}

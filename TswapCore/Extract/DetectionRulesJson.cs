using System.Text.Json.Serialization;
using SecretLocator;

namespace TswapCore.Extract;

/// <summary>
/// Brief T72b (#171), D9: the operator rules file as <c>extract rule add|remove</c> writes it (all five lists, always);
/// brief B3d (#171), D1: then the four policy keys, each only when set (null is not written).
/// </summary>
public sealed record DetectionRulesDocument(
    List<string> KeyWords, List<string> ValuePrefixes, List<string> ExcludeKeys, List<string> ExcludePaths,
    List<AttachEntryJson> AttachSettings,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? AttachPtraceCheck,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] List<string>? AttachAllowTerminals,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] List<string>? AttachTerminalVariables,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] List<string>? AttachTerminalPrograms);

/// <summary>One <c>attach_settings</c> entry as written.</summary>
public sealed record AttachEntryJson(string Id, string Location, string ValueMac);

/// <summary>Snake_case, indented: the file's own form.</summary>
[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower)]
[JsonSerializable(typeof(DetectionRulesDocument))]
public partial class DetectionRulesJsonContext : JsonSerializerContext;

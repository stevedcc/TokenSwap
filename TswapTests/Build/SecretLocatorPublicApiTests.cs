using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;
using TswapCore.Extract;
using TswapTests.Docs;
using Xunit;

namespace TswapTests.Build;

/// <summary>
/// Stage C of docs/design/2026-12-secretlocator-plan.md, item 2: SecretLocator's public surface as a checked-in text, so a
/// change to it is a line in a diff and is made on purpose. What a record adds by itself (equality, Deconstruct, the copy
/// constructor) isn't listed.
/// </summary>
public class SecretLocatorPublicApiTests
{
    private const string Snapshot = "TswapTests/Build/SecretLocator.PublicApi.txt";

    private static readonly Assembly Library = typeof(SecretScan).Assembly;

    private const BindingFlags Declared = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;

    [Fact]
    public void ThePublicSurface_IsTheCheckedInText()
    {
        var actual = Surface();
        var expected = File.ReadAllText(Path.Combine(MarkdownLinks.RepoRoot(), Snapshot)).Replace("\r\n", "\n");
        if (actual == expected)
            return;
        var written = Path.Combine(AppContext.BaseDirectory, "SecretLocator.PublicApi.actual.txt");
        File.WriteAllText(written, actual);
        var (was, now) = (expected.Split('\n'), actual.Split('\n'));
        Assert.Fail($"SecretLocator's public surface changed. If that is meant, copy {written} over {Snapshot}.\n" +
                    string.Join("\n", was.Except(now).Select(l => "- " + l).Concat(now.Except(was).Select(l => "+ " + l))));
    }

    /// <summary>A host must never need the YAML parser's own types: another parser, or another version, is then no change to it.</summary>
    [Fact]
    public void NoTypeOfTheYamlParser_IsOnTheSurface()
    {
        var surface = Surface();
        Assert.Contains("TswapCore.Yaml.YamlNode", surface);
        Assert.DoesNotContain("YamlDotNet", surface);
    }

    /// <summary>The library is the host's to use by its public surface alone.</summary>
    [Fact]
    public void OnlyTheTests_SeeTheInternals() =>
        Assert.Equal(["TswapTests"], Library.GetCustomAttributes<InternalsVisibleToAttribute>().Select(a => a.AssemblyName));

    /// <summary>It stands alone: no tswap assembly is behind it.</summary>
    [Fact]
    public void ItReferences_NothingOfTswaps() =>
        Assert.DoesNotContain(Library.GetReferencedAssemblies(), a => a.Name!.StartsWith("Tswap", StringComparison.OrdinalIgnoreCase));

    private static string Surface()
    {
        var text = new StringBuilder();
        foreach (var type in Library.GetExportedTypes().OrderBy(t => t.FullName, StringComparer.Ordinal))
        {
            text.Append(Kind(type)).Append(' ').Append(Name(type));
            if (type.BaseType is { } b && b != typeof(object) && b != typeof(ValueType) && b != typeof(Enum) && !typeof(Delegate).IsAssignableFrom(type))
                text.Append(" : ").Append(Name(b));
            text.Append('\n');
            foreach (var line in Members(type).Order(StringComparer.Ordinal))
                text.Append("    ").Append(line).Append('\n');
        }
        return text.ToString();
    }

    private static bool IsRecord(Type type) => type.GetMethod("PrintMembers", Declared) is not null;

    private static string Kind(Type type)
    {
        var record = IsRecord(type) ? "record " : "";
        if (type.IsEnum)
            return (type.IsDefined(typeof(FlagsAttribute)) ? "[Flags] " : "") + "enum";
        if (type.IsInterface)
            return "interface";
        if (type.IsValueType)
            return (type.IsDefined(typeof(IsReadOnlyAttribute)) ? "readonly " : "") + record + "struct";
        return (type is { IsAbstract: true, IsSealed: true } ? "static " : type.IsAbstract ? "abstract " : type.IsSealed ? "sealed " : "") + record + "class";
    }

    private static IEnumerable<string> Members(Type type)
    {
        if (type.IsEnum)
        {
            foreach (var name in Enum.GetNames(type))
                yield return $"{name} = {Convert.ToInt64(Enum.Parse(type, name)):D}";
            yield break;
        }
        var nullability = new NullabilityInfoContext();
        var record = IsRecord(type);
        foreach (var f in type.GetFields(Declared).Where(f => f.IsPublic || f.IsFamily))
            yield return $"{(f.IsLiteral ? "const" : (f.IsStatic ? "static " : "") + (f.IsInitOnly ? "readonly" : "mutable"))} " +
                         $"{Typed(nullability.Create(f))} {f.Name}{(f.IsLiteral ? " = " + Literal(f.GetRawConstantValue()) : "")}";
        foreach (var p in type.GetProperties(Declared))
        {
            var (get, set) = (Visible(p.GetMethod), Visible(p.SetMethod));
            if (!get && !set)
                continue;
            var init = set && p.SetMethod!.ReturnParameter.GetRequiredCustomModifiers().Contains(typeof(IsExternalInit));
            yield return $"{Modifiers((p.GetMethod ?? p.SetMethod)!)}{Typed(nullability.Create(p))} {p.Name} {{{(get ? " get;" : "")}{(set ? init ? " init;" : " set;" : "")} }}";
        }
        foreach (var c in type.GetConstructors(Declared).Where(c => Visible(c) && !c.IsStatic))
            if (!(record && c.GetParameters() is [var only] && only.ParameterType == type))
                yield return $"{(c.IsFamily ? "protected " : "")}new({Parameters(c, nullability)})";
        foreach (var m in type.GetMethods(Declared).Where(m => Visible(m) && !m.IsSpecialName))
            if (!m.IsDefined(typeof(CompilerGeneratedAttribute)) && m.Name is not ("ToString" or "<Clone>$"))
                yield return $"{Modifiers(m)}{Typed(nullability.Create(m.ReturnParameter))} {m.Name}({Parameters(m, nullability)})";
    }

    private static bool Visible(MethodBase? m) => m is not null && (m.IsPublic || m.IsFamily || m.IsFamilyOrAssembly);

    private static string Modifiers(MethodInfo m) =>
        (m.IsPublic ? "" : "protected ") + (m.IsStatic ? "static " : m.IsAbstract ? "abstract " : m.IsVirtual && !m.IsFinal ? "virtual " : "");

    private static string Parameters(MethodBase m, NullabilityInfoContext nullability) =>
        string.Join(", ", m.GetParameters().Select(p =>
            (p.IsOut ? "out " : p.ParameterType.IsByRef ? "ref " : "") + Typed(nullability.Create(p)) + " " + p.Name +
            (p.HasDefaultValue ? " = " + Literal(p.RawDefaultValue) : "")));

    private static string Literal(object? value) => value switch
    {
        null => "null",
        string s => "\"" + s + "\"",
        bool b => b ? "true" : "false",
        _ => Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture)!,
    };

    /// <summary>A type with its nullable annotations, generic arguments' included.</summary>
    private static string Typed(NullabilityInfo info)
    {
        var type = info.Type.IsByRef ? info.Type.GetElementType()! : info.Type;
        if (Nullable.GetUnderlyingType(type) is { } inner)
            return Name(inner) + "?";
        var name = type.IsArray && info.ElementType is { } element ? Typed(element) + "[]"
            : type.IsGenericType && info.GenericTypeArguments.Length == type.GetGenericArguments().Length
                ? Bare(type) + "<" + string.Join(", ", info.GenericTypeArguments.Select(Typed)) + ">"
            : Name(type);
        return name + (!type.IsValueType && info.ReadState is NullabilityState.Nullable ? "?" : "");
    }

    private static string Name(Type type) =>
        type.IsArray ? Name(type.GetElementType()!) + "[]"
        : type.IsGenericType ? Bare(type) + "<" + string.Join(", ", type.GetGenericArguments().Select(Name)) + ">"
        : Bare(type);

    private static string Bare(Type type)
    {
        var name = type.Namespace?.StartsWith("System", StringComparison.Ordinal) is true ? type.Name : type.FullName ?? type.Name;
        return name.Split('`')[0].Replace('+', '.');
    }
}

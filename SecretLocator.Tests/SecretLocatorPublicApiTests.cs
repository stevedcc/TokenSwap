using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;
using System.Xml.Linq;
using Xunit;

namespace SecretLocator.Tests;

/// <summary>
/// Stage C of docs/design/2026-12-secretlocator-plan.md, item 2: SecretLocator's public surface as a checked-in text, so a
/// change to it is a line in a diff and is made on purpose. What a record adds by itself (equality, Deconstruct, the copy
/// constructor) isn't listed.
/// </summary>
public class SecretLocatorPublicApiTests
{
    private const string Snapshot = "SecretLocator.Tests/SecretLocator.PublicApi.txt";

    private static readonly Assembly Library = typeof(SecretScan).Assembly;

    private const BindingFlags Declared = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;

    [Fact]
    public void ThePublicSurface_IsTheCheckedInText()
    {
        var actual = Surface();
        var expected = File.ReadAllText(Path.Combine(Repository.Root(), Snapshot)).Replace("\r\n", "\n");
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
        Assert.Contains("SecretLocator.Yaml.YamlNode", surface);
        Assert.DoesNotContain("YamlDotNet", surface);
    }

    /// <summary>The library is the host's to use by its public surface alone.</summary>
    [Fact]
    public void OnlyTheTests_SeeTheInternals() =>
        Assert.Equal(["SecretLocator.Tests"], Library.GetCustomAttributes<InternalsVisibleToAttribute>().Select(a => a.AssemblyName));

    /// <summary>It stands alone: no tswap assembly is behind it.</summary>
    [Fact]
    public void ItReferences_NothingOfTswaps() =>
        Assert.DoesNotContain(Library.GetReferencedAssemblies(), a => a.Name!.StartsWith("Tswap", StringComparison.OrdinalIgnoreCase));

    /// <summary>Nor behind these tests: the library is the one project they reference.</summary>
    [Fact]
    public void TheseTests_ReferenceTheLibraryAlone() =>
        Assert.Equal(["SecretLocator.csproj"], XDocument.Load(Path.Combine(Repository.Root(), "SecretLocator.Tests", "SecretLocator.Tests.csproj"))
            .Descendants("ProjectReference").Select(r => r.Attribute("Include")!.Value.Split('/', '\\')[^1]));

    public interface ISample;

    public class Sample<T> : ISample, IDisposable where T : class
    {
        public event EventHandler? Changed;
        public int this[string name, in int at] => name.Length + at;
        public int Count { get; protected set; }
        public static implicit operator string(Sample<T> s) => s.ToString();
        public void Add<TItem>(params TItem[] items) where TItem : struct => Changed?.Invoke(items, EventArgs.Empty);
        public void Take<TSample>(TSample sample) where TSample : ISample => Changed?.Invoke(sample, EventArgs.Empty);
        public void Dispose() => GC.SuppressFinalize(this);
        public override string ToString() => "sample";
    }

    /// <summary>What the library has none of today is listed too, so that its first event or operator is a diff (PR #632 review).</summary>
    [Fact]
    public void TheListing_ShowsEveryKindOfMember()
    {
        var lines = Surface([typeof(Sample<>)]).Split('\n').Select(l => l.Trim().Replace("SecretLocator.Tests.SecretLocatorPublicApiTests.", "")).ToList();
        Assert.Equal("class Sample<T> : IDisposable, ISample where T : ReferenceTypeConstraint", lines[0]);
        foreach (var member in new[]
                 {
                     "event EventHandler Changed", "Int32 Item[String name, in Int32 at] { get; }", "Int32 Count { get; protected set; }",
                     "static String op_Implicit(Sample<T> s)", "override String ToString()", "Void Dispose()",
                 })
            Assert.Contains(member, lines);
        Assert.Contains("Void Take<TSample>(TSample sample) where TSample : ISample", lines);
        Assert.Contains(lines, l => l.StartsWith("Void Add<TItem>(params TItem[] items) where TItem : ", StringComparison.Ordinal));
    }

    private static string Surface() => Surface(Library.GetExportedTypes());

    private static string Surface(IEnumerable<Type> types)
    {
        var text = new StringBuilder();
        foreach (var type in types.OrderBy(t => t.FullName, StringComparer.Ordinal))
        {
            text.Append(Kind(type)).Append(' ').Append(Name(type));
            var bases = new List<string>();
            if (type.BaseType is { } b && b != typeof(object) && b != typeof(ValueType) && b != typeof(Enum) && !typeof(Delegate).IsAssignableFrom(type))
                bases.Add(Name(b));
            // A record's own IEquatable is part of being a record; an enum's interfaces and a delegate's are the runtime's.
            if (!type.IsEnum && !typeof(Delegate).IsAssignableFrom(type))
                bases.AddRange(type.GetInterfaces().Where(i => !(IsRecord(type) && i == typeof(IEquatable<>).MakeGenericType(type))).Select(Name).Order(StringComparer.Ordinal));
            if (bases.Count > 0)
                text.Append(" : ").Append(string.Join(", ", bases));
            text.Append(Constraints(type.IsGenericType ? type.GetGenericArguments() : [])).Append('\n');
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
            var (getter, setter) = (get ? Access(p.GetMethod!) + "get; " : "", set ? Access(p.SetMethod!) + (init ? "init; " : "set; ") : "");
            var index = p.GetIndexParameters() is { Length: > 0 } ? "[" + Parameters(p.GetIndexParameters(), nullability) + "]" : "";
            yield return $"{Kinds((get ? p.GetMethod : p.SetMethod)!)}{Typed(nullability.Create(p))} {p.Name}{index} {{ {getter}{setter}}}";
        }
        foreach (var e in type.GetEvents(Declared).Where(e => Visible(e.AddMethod)))
            yield return $"{Access(e.AddMethod!)}{Kinds(e.AddMethod!)}event {Name(e.EventHandlerType!)} {e.Name}";
        foreach (var c in type.GetConstructors(Declared).Where(c => Visible(c) && !c.IsStatic))
            if (!(record && c.GetParameters() is [var only] && only.ParameterType == type))
                yield return $"{(c.IsFamily ? "protected " : "")}new({Parameters(c.GetParameters(), nullability)})";
        foreach (var m in type.GetMethods(Declared).Where(m => Visible(m) && (!m.IsSpecialName || m.Name.StartsWith("op_", StringComparison.Ordinal))))
            if (!m.IsDefined(typeof(CompilerGeneratedAttribute)) && m.Name is not "<Clone>$")
                yield return $"{Access(m)}{Kinds(m)}{Typed(nullability.Create(m.ReturnParameter))} {m.Name}{Generic(m)}({Parameters(m.GetParameters(), nullability)})" +
                             Constraints(m.IsGenericMethod ? m.GetGenericArguments() : []);
    }

    private static bool Visible(MethodBase? m) => m is not null && (m.IsPublic || m.IsFamily || m.IsFamilyOrAssembly);

    private static string Access(MethodBase m) => m.IsPublic ? "" : "protected ";

    /// <summary>An override is named as one: dropping a ToString that hides a value is a change of the surface.</summary>
    private static string Kinds(MethodInfo m) =>
        m.IsStatic ? "static " : m.IsAbstract ? "abstract " : m.GetBaseDefinition() != m ? "override " : m.IsVirtual && !m.IsFinal ? "virtual " : "";

    private static string Generic(MethodInfo m) =>
        m.IsGenericMethod ? "<" + string.Join(", ", m.GetGenericArguments().Select(a => a.Name)) + ">" : "";

    private static string Constraints(Type[] arguments) =>
        string.Concat(arguments.Where(a => a.GetGenericParameterConstraints().Length > 0 || a.GenericParameterAttributes != GenericParameterAttributes.None)
            .Select(a => $" where {a.Name} : {string.Join(", ", (a.GenericParameterAttributes == GenericParameterAttributes.None ? Array.Empty<string>() : [a.GenericParameterAttributes.ToString()]).Concat(a.GetGenericParameterConstraints().Select(Name)))}"));

    private static string Parameters(ParameterInfo[] parameters, NullabilityInfoContext nullability) =>
        string.Join(", ", parameters.Select(p =>
            (p.IsDefined(typeof(ParamArrayAttribute)) || p.IsDefined(typeof(ParamCollectionAttribute)) ? "params " : "") +
            (p.IsOut ? "out " : p.ParameterType.IsByRef ? p.IsDefined(typeof(IsReadOnlyAttribute)) ? "in " : "ref " : "") + Typed(nullability.Create(p)) + " " + p.Name +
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

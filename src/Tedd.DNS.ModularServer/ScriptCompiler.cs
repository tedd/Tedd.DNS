using System.Collections.Immutable;
using System.Reflection;
using System.Runtime.Loader;
using System.Text;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Emit;
using Microsoft.CodeAnalysis.Text;
using Tedd.DNS.Client;
using Tedd.DNS.Client.Mdns;
using Tedd.DNS.Llmnr;
using Tedd.DNS.NetBios;
using Tedd.DNS.Server.Mdns;
using Tedd.DNS.ZoneFiles;

namespace Tedd.DNS.Modular;

/// <summary>The severity of a <see cref="ScriptDiagnostic"/>.</summary>
public enum ScriptDiagnosticSeverity
{
    Info,
    Warning,
    Error,
}

/// <summary>A compiler message for a script. Lines and columns start at 1.</summary>
public sealed record ScriptDiagnostic(ScriptDiagnosticSeverity Severity, string Id, string Message, int Line, int Column, int EndLine, int EndColumn)
{
    public override string ToString() => $"({Line},{Column}): {Severity.ToString().ToLowerInvariant()} {Id}: {Message}";
}

/// <summary>The result of <see cref="ScriptCompiler.Compile"/>.</summary>
public sealed class ScriptCompilation
{
    internal ScriptCompilation(IReadOnlyList<ScriptDiagnostic> diagnostics, byte[]? image)
    {
        Diagnostics = diagnostics;
        Image = image;
    }

    /// <summary>True if the script has no errors.</summary>
    public bool Success => !Diagnostics.Any(d => d.Severity == ScriptDiagnosticSeverity.Error);

    /// <summary>Errors and warnings, in source order.</summary>
    public IReadOnlyList<ScriptDiagnostic> Diagnostics { get; }

    /// <summary>The compiled assembly, or null if the script has errors or the compilation was a check only.</summary>
    public byte[]? Image { get; }
}

/// <summary>
/// Compiles C# scripts with Roslyn. A script is a normal C# file with one or more public classes that implement
/// <see cref="IDnsScript"/>. It can use every assembly of the server process.
/// </summary>
/// <remarks>Scripts run with the full rights of the server process. Only trusted administrators must be able to change them.</remarks>
public static class ScriptCompiler
{
    /// <summary>The namespaces that every script has without a using directive.</summary>
    public static IReadOnlyList<string> ImplicitUsings { get; } =
    [
        "System", "System.Collections.Concurrent", "System.Collections.Generic", "System.Linq", "System.Net", "System.Text",
        "System.Text.RegularExpressions", "System.Threading", "System.Threading.Tasks", "Tedd.DNS", "Tedd.DNS.Client",
        "Tedd.DNS.Client.Mdns", "Tedd.DNS.Llmnr", "Tedd.DNS.Modular", "Tedd.DNS.NetBios", "Tedd.DNS.Server.Mdns", "Tedd.DNS.ZoneFiles",
    ];

    private static readonly CSharpParseOptions ParseOptions = new(LanguageVersion.Latest);

    private static readonly SyntaxTree GlobalUsings = CSharpSyntaxTree.ParseText(
        SourceText.From(string.Concat(ImplicitUsings.Select(n => $"global using {n};\n")), Encoding.UTF8), ParseOptions, "GlobalUsings.g.cs");

    private static readonly CSharpCompilationOptions CompilationOptions = new(OutputKind.DynamicallyLinkedLibrary,
        optimizationLevel: OptimizationLevel.Release, nullableContextOptions: NullableContextOptions.Enable, allowUnsafe: false,
        // CS1701/CS1702: assembly version unification, expected when the references come from the running process.
        specificDiagnosticOptions: ImmutableDictionary<string, ReportDiagnostic>.Empty.Add("CS1701", ReportDiagnostic.Suppress).Add("CS1702", ReportDiagnostic.Suppress));

    private static readonly Lazy<MetadataReference[]> References = new(LoadReferences);

    private static MetadataReference[] LoadReferences()
    {
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES") is string trusted)
            foreach (string path in trusted.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)) paths.Add(path);
        // The contract assemblies must be present even if a host loads them from outside the trusted list.
        foreach (Assembly assembly in new[] { typeof(IDnsScript).Assembly, typeof(DnsName).Assembly, typeof(IDnsClient).Assembly, typeof(MdnsClient).Assembly, typeof(MdnsServer).Assembly, typeof(LlmnrServer).Assembly, typeof(NetBiosServer).Assembly, typeof(DnsZoneFile).Assembly, typeof(object).Assembly })
            if (!string.IsNullOrEmpty(assembly.Location)) paths.Add(assembly.Location);
        foreach (Assembly assembly in AssemblyLoadContext.Default.Assemblies)
            if (!assembly.IsDynamic && !string.IsNullOrEmpty(assembly.Location)) paths.Add(assembly.Location);

        var references = new List<MetadataReference>(paths.Count);
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string path in paths)
        {
            // Two files with the same assembly name (for example from a test host) would make every type ambiguous.
            if (!File.Exists(path) || !names.Add(Path.GetFileNameWithoutExtension(path))) continue;
            try
            {
                using FileStream stream = File.OpenRead(path);
                using var pe = new System.Reflection.PortableExecutable.PEReader(stream);
                if (!pe.HasMetadata) continue;
            }
            catch (Exception e) when (e is IOException or BadImageFormatException or UnauthorizedAccessException)
            {
                continue;
            }
            references.Add(MetadataReference.CreateFromFile(path));
        }
        return [.. references];
    }

    /// <summary>Compiles a script.</summary>
    /// <param name="name">The script name. It is the file name in the diagnostics and in stack traces.</param>
    /// <param name="emit">False: only check the code; <see cref="ScriptCompilation.Image"/> stays null.</param>
    public static ScriptCompilation Compile(string name, string code, bool emit = true)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(code);
        SyntaxTree tree = CSharpSyntaxTree.ParseText(SourceText.From(code, Encoding.UTF8), ParseOptions, name + ".cs");
        CSharpCompilation compilation = CSharpCompilation.Create($"TeddDnsScript.{name}.{Guid.NewGuid():N}", [GlobalUsings, tree], References.Value, CompilationOptions);

        byte[]? image = null;
        ImmutableArray<Diagnostic> diagnostics;
        if (emit)
        {
            using var stream = new MemoryStream();
            // The embedded debug information gives script line numbers in stack traces.
            EmitResult result = compilation.Emit(stream, options: new EmitOptions(debugInformationFormat: DebugInformationFormat.Embedded));
            diagnostics = result.Diagnostics;
            if (result.Success) image = stream.ToArray();
        }
        else diagnostics = compilation.GetDiagnostics();

        var list = new List<ScriptDiagnostic>();
        foreach (Diagnostic diagnostic in diagnostics.OrderBy(d => d.Location.SourceSpan.Start))
        {
            if (diagnostic.Severity is not (DiagnosticSeverity.Error or DiagnosticSeverity.Warning)) continue;
            FileLinePositionSpan span = diagnostic.Location.GetLineSpan();
            list.Add(new ScriptDiagnostic(diagnostic.Severity == DiagnosticSeverity.Error ? ScriptDiagnosticSeverity.Error : ScriptDiagnosticSeverity.Warning,
                diagnostic.Id, diagnostic.GetMessage(System.Globalization.CultureInfo.InvariantCulture),
                span.StartLinePosition.Line + 1, span.StartLinePosition.Character + 1, span.EndLinePosition.Line + 1, span.EndLinePosition.Character + 1));
        }
        if (image is not null || !emit)
        {
            // A script without a plugin class compiles, but does nothing. Say so, because the cause is hard to find.
            bool hasPlugin = tree.GetRoot().DescendantNodes().OfType<Microsoft.CodeAnalysis.CSharp.Syntax.ClassDeclarationSyntax>().Any(c =>
            {
                INamedTypeSymbol? symbol = compilation.GetSemanticModel(tree).GetDeclaredSymbol(c);
                return symbol is { IsAbstract: false, DeclaredAccessibility: Accessibility.Public }
                    && symbol.AllInterfaces.Any(i => i.Name == nameof(IDnsScript) && i.ContainingNamespace.ToDisplayString() == typeof(IDnsScript).Namespace);
            });
            if (!hasPlugin && !list.Any(d => d.Severity == ScriptDiagnosticSeverity.Error))
                list.Add(new ScriptDiagnostic(ScriptDiagnosticSeverity.Warning, "TDNS001",
                    "The script has no public non-abstract class that implements IDnsScript (or derives from DnsScript). The server will not call it.", 1, 1, 1, 1));
        }
        return new ScriptCompilation(list, image);
    }
}

/// <summary>The collectible load context of one script generation. A script reload unloads the old assemblies.</summary>
internal sealed class ScriptLoadContext() : AssemblyLoadContext("Tedd.DNS scripts", isCollectible: true)
{
    // Null sends every dependency to the default context, so scripts share the server's types.
    protected override Assembly? Load(AssemblyName assemblyName) => null;
}

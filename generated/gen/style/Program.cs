// Gives the public interface of the generated library the ways of C#: properties for GetX()/IsX()/SetX(), MaxValue for MAX_VALUE, I before interfaces.
//
//   style <folder>... [-t <test folder>...] [-off <name>[,<name>...]] [-r <assembly>...]
//
// The .cs files of all folders are one compilation and are rewritten in place, so tests go with the library. What does not compile after a rename
// keeps its name: the tool renames again without it until the compiler is content.
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Text;

// XmlDocs is a style of the converter in Java and nothing to do here.
string[] styles = ["XmlDocs", "Properties", "Constants", "Interfaces"];
var off = args.SkipWhile(a => a != "-off").Skip(1).Take(1).SelectMany(a => a.Split(',', StringSplitOptions.RemoveEmptyEntries)).ToHashSet(StringComparer.OrdinalIgnoreCase);
if (off.FirstOrDefault(o => !styles.Contains(o, StringComparer.OrdinalIgnoreCase)) is { } unknown) {
	Console.WriteLine($"There is no style {unknown}; there are {string.Join(", ", styles)}.");
	return 2;
}
var given = args.TakeWhile(a => a is not ("-r" or "-off")).ToArray();
var folders = given.TakeWhile(a => a != "-t").ToArray();
var testFolders = given.SkipWhile(a => a != "-t").Skip(1).ToArray();
// The symbols of the Release build of the library; the tests are built with DEBUG as well.
var symbols = new List<string> { "TRACE", "RELEASE", "NET", "NET11_0", "NETCOREAPP" };
for (var v = 5; v <= 11; v++) symbols.Add($"NET{v}_0_OR_GREATER");
foreach (var v in new[] { "1_0", "1_1", "2_0", "2_1", "2_2", "3_0", "3_1" }) symbols.Add($"NETCOREAPP{v}_OR_GREATER");
var parse = new CSharpParseOptions(LanguageVersion.Preview, preprocessorSymbols: symbols);
var parseTests = parse.WithPreprocessorSymbols(symbols.Append("DEBUG"));
static IEnumerable<string> Sources(IEnumerable<string> of) => of.SelectMany(f => Directory.EnumerateFiles(f, "*.cs", SearchOption.AllDirectories)).Order(StringComparer.Ordinal);
var tests = Sources(testFolders).ToHashSet();
var files = Sources(folders).Concat(tests.Order(StringComparer.Ordinal)).ToArray();
CSharpParseOptions Options(string file) => tests.Contains(file) ? parseTests : parse;
var trees = new SyntaxTree[files.Length];
Parallel.For(0, files.Length, i => trees[i] = CSharpSyntaxTree.ParseText(SourceText.From(File.ReadAllBytes(files[i]), File.ReadAllBytes(files[i]).Length, Encoding.UTF8), Options(files[i]), files[i]));
var references = ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!).Split(Path.PathSeparator)
	.Where(p => !Path.GetFileName(p).StartsWith("Microsoft.CodeAnalysis") && Path.GetFileName(p) != "style.dll")
	.Concat(args.SkipWhile(a => a != "-r").Skip(1)).Select(p => MetadataReference.CreateFromFile(p)).ToList();
var options = new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, allowUnsafe: true);
var original = CSharpCompilation.Create("BouncyCastle.Styled", trees, references, options);
var errors = original.GetDiagnostics().Where(d => d.Severity == DiagnosticSeverity.Error).ToList();
if (errors.Count > 0) {
	foreach (var e in errors.Take(10)) Console.WriteLine(e);
	Console.WriteLine($"{errors.Count} errors before anything was renamed.");
	return 1;
}

var plan = new Planner(original).Plan(off);
Console.WriteLine($"Planned: {string.Join(", ", plan.Values.GroupBy(r => r.Kind).Select(g => $"{g.Select(r => r.Group).Distinct().Count()} {g.Key}"))}");
var blocked = new HashSet<string>();
// The names of types that a new member of the same name would hide.
var introduced = plan.Values.Where(r => r.Kind != "interfaces").Select(r => r.New).ToHashSet();
for (var round = 1; ; round++) {
	var renames = plan.Where(p => !blocked.Contains(p.Value.Group)).ToDictionary();
	var made = new SyntaxTree[trees.Length];
	var expected = new (TextSpan, string)[trees.Length][];
	Parallel.For(0, trees.Length, i => {
		var root = new Rewriter(original.GetSemanticModel(trees[i]), renames, introduced).Visit(trees[i].GetRoot());
		if (root != trees[i].GetRoot()) expected[i] = root!.GetAnnotatedNodes(Rewriter.Binding).Select(n => (n.Span, n.GetAnnotations(Rewriter.Binding).First().Data!)).ToArray();
		made[i] = root == trees[i].GetRoot() ? trees[i] : CSharpSyntaxTree.ParseText(SourceText.From(root!.ToFullString(), Encoding.UTF8), Options(files[i]), files[i]);
	});
	var result = CSharpCompilation.Create("BouncyCastle.Styled", made, references, options);
	errors = result.GetDiagnostics().Where(d => d.Severity == DiagnosticSeverity.Error).ToList();
	Console.WriteLine($"Round {round}: {errors.Count} errors, {blocked.Count} names kept.");
	// A name that stands alone must still mean what it meant: a new member could take it over without any error.
	var moved = new List<string>();
	var had = blocked.Count;
	if (errors.Count == 0) {
		for (var i = 0; i < trees.Length; i++) {
			if (expected[i] is not { Length: > 0 }) continue;
			var model = result.GetSemanticModel(made[i]);
			var root = made[i].GetRoot();
			foreach (var (span, meant) in expected[i]) {
				var node = root.FindNode(span, getInnermostNodeForTie: true);
				var info = model.GetSymbolInfo(node);
				if ((info.Symbol ?? info.CandidateSymbols.FirstOrDefault()) is not { } now) continue;
				var means = Rewriter.Meaning(now, now.Name);
				if (means == meant) continue;
				moved.Add($"{files[i]}: {node} meant {meant} and means {means}");
				foreach (var r in renames.Values) if (r.New == now.Name) blocked.Add(r.Group);
			}
		}
		Console.WriteLine($"{moved.Count} names took over another meaning.");
		foreach (var m in moved.Take(12)) Console.WriteLine(m);
	}
	if (errors.Count == 0 && moved.Count > 0 && blocked.Count > had && round < 25) continue;
	if (errors.Count == 0) {
		if (moved.Count > 0) return 1;
		for (var i = 0; i < trees.Length; i++)
			if (made[i] != trees[i]) File.WriteAllText(files[i], made[i].GetText().ToString(), trees[i].GetText().Encoding is { } && File.ReadAllBytes(files[i]) is [0xEF, 0xBB, 0xBF, ..] ? new UTF8Encoding(true) : new UTF8Encoding(false));
		var done = renames.Values.GroupBy(r => r.Kind).Select(g => $"{g.Select(r => r.Group).Distinct().Count()} {g.Key}");
		Console.WriteLine($"Renamed: {string.Join(", ", done)}");
		return 0;
	}
	if (Environment.GetEnvironmentVariable("STYLE_ERRORS") is { } log)
		File.AppendAllLines(log, errors.Select(e => $"{round}\t{e.Id}\t{e.GetMessage()}\t{e.Location.SourceTree?.GetText().Lines.GetLineFromPosition(e.Location.SourceSpan.Start)}"));
	// What the lines with errors name, before or after, keeps its old name.
	var byName = renames.Values.SelectMany(r => new[] { (r.Old, r.Group), (r.New, r.Group) }).ToLookup(p => p.Item1, p => p.Group);
	var before = blocked.Count;
	foreach (var error in errors) {
		if (error.Location.SourceTree is not { } tree) continue;
		var text = tree.GetText();
		var line = text.Lines.GetLineFromPosition(error.Location.SourceSpan.Start);
		var span = error.Location.SourceSpan.Length is > 0 and < 200 ? error.Location.SourceSpan : line.Span;
		var words = Regex.Matches(text.ToString(span) + " " + error.GetMessage(), @"\b[A-Za-z_]\w*\b").Select(m => m.Value).ToHashSet();
		var hit = words.SelectMany(w => byName[w]).ToList();
		if (hit.Count == 0) hit = Regex.Matches(line.ToString(), @"\b[A-Za-z_]\w*\b").SelectMany(m => byName[m.Value]).ToList();
		foreach (var group in hit) blocked.Add(group);
	}
	if (blocked.Count == before || round == 25) {
		foreach (var e in errors.Take(20)) Console.WriteLine(e);
		return 1;
	}
}

record Rename(string Old, string New, string Kind, string Group);

/// <summary>Decides the new names. All of an override and implementation chain share a group and change together or not at all.</summary>
sealed class Planner(CSharpCompilation compilation) {
	private readonly Dictionary<string, Rename> plan = new();
	private readonly List<INamedTypeSymbol> types = new();
	private readonly Dictionary<INamedTypeSymbol, List<INamedTypeSymbol>> derived = new(SymbolEqualityComparer.Default);
	private readonly Dictionary<INamedTypeSymbol, HashSet<string>> claimed = new(SymbolEqualityComparer.Default);
	private readonly Dictionary<ISymbol, ISymbol> parent = new(SymbolEqualityComparer.Default);

	public static string Key(ISymbol s) => s.OriginalDefinition.GetDocumentationCommentId() ?? "";

	/// <summary>The support library is written by hand and keeps its names.</summary>
	private static bool Support(ISymbol s) => s.ContainingNamespace?.ToDisplayString().Split('.').Contains("Sharpen") == true;

	public Dictionary<string, Rename> Plan(HashSet<string> off) {
		Collect(compilation.Assembly.GlobalNamespace);
		foreach (var type in types)
			foreach (var b in Bases(type)) (derived.TryGetValue(b, out var list) ? list : derived[b] = new()).Add(type);
		if (!off.Contains("Interfaces")) Interfaces();
		if (!off.Contains("Properties")) Properties();
		if (!off.Contains("Constants")) Constants();
		return plan;
	}

	private void Collect(INamespaceOrTypeSymbol of) {
		foreach (var member in of.GetMembers()) {
			if (member is INamespaceSymbol n) Collect(n);
			if (member is INamedTypeSymbol t && t.Locations.Any(l => l.IsInSource)) {
				types.Add(t);
				Collect(t);
			}
		}
	}

	private static IEnumerable<INamedTypeSymbol> Bases(INamedTypeSymbol type) =>
		(type.BaseType is { } b ? new[] { b } : []).Concat(type.Interfaces).Select(t => t.OriginalDefinition);

	private static bool Exposed(ISymbol s) {
		for (; s is not null and not INamespaceSymbol; s = s.ContainingSymbol)
			if (s.DeclaredAccessibility is not (Accessibility.Public or Accessibility.Protected or Accessibility.ProtectedOrInternal)
					&& !(s is IMethodSymbol { ExplicitInterfaceImplementations.Length: > 0 })) return false;
		return true;
	}

	/// <summary>The type, what it derives from and what derives from it, and what those derive from: where a new name could be mistaken.</summary>
	private HashSet<INamedTypeSymbol> Family(INamedTypeSymbol type) {
		var down = new HashSet<INamedTypeSymbol>(SymbolEqualityComparer.Default);
		var open = new Stack<INamedTypeSymbol>([type.OriginalDefinition]);
		while (open.Count > 0) {
			var t = open.Pop();
			if (down.Add(t) && derived.TryGetValue(t, out var more)) foreach (var m in more) open.Push(m);
		}
		var all = new HashSet<INamedTypeSymbol>(down, SymbolEqualityComparer.Default);
		foreach (var t in down) open.Push(t);
		while (open.Count > 0) {
			var t = open.Pop();
			foreach (var b in Bases(t)) if (b.SpecialType != SpecialType.System_Object && all.Add(b)) open.Push(b);
		}
		return all;
	}

	/// <summary>Takes the name in all the types, unless one of them has something of that name already.</summary>
	private bool Claim(IEnumerable<INamedTypeSymbol> of, string name, ISet<ISymbol> except) {
		var family = new HashSet<INamedTypeSymbol>(SymbolEqualityComparer.Default);
		foreach (var type in of) family.UnionWith(Family(type));
		if (name is "Equals" or "GetHashCode" or "ToString" or "GetType" or "Finalize" or "MemberwiseClone" or "ReferenceEquals") return false;
		foreach (var type in family) {
			if (claimed.TryGetValue(type, out var taken) && taken.Contains(name)) return false;
			if (type.GetMembers(name).Any(m => !except.Contains(m.OriginalDefinition))) return false;
		}
		if (of.Any(t => t.Name == name)) return false;
		// Only the declaring types get the name: a sibling may have the same, a base or derived one is in its family.
		foreach (var type in of.Select(t => t.OriginalDefinition)) (claimed.TryGetValue(type, out var taken) ? taken : claimed[type] = new()).Add(name);
		return true;
	}

	private void Interfaces() {
		foreach (var type in types.Where(t => t.TypeKind == TypeKind.Interface && Exposed(t) && !Support(t) && !Regex.IsMatch(t.Name, "^I[A-Z]"))) {
			var name = "I" + type.Name;
			var container = (INamespaceOrTypeSymbol?)type.ContainingType ?? type.ContainingNamespace;
			if (container.GetMembers(name).Length == 0) plan[Key(type)] = new(type.Name, name, "interfaces", Key(type));
		}
	}

	private static string ConstantCase(string name) {
		var all = new StringBuilder();
		foreach (var word in name.Split('_', StringSplitOptions.RemoveEmptyEntries)) {
			if (all.Length > 0 && char.IsDigit(all[^1]) && char.IsDigit(word[0])) all.Append('_');
			all.Append(word[0]).Append(word[1..].ToLowerInvariant());
		}
		return all.ToString();
	}

	private void Constants() {
		foreach (var type in types) {
			var wanted = type.GetMembers().OfType<IFieldSymbol>()
				.Where(f => (f.IsConst || f.IsStatic && f.IsReadOnly) && Exposed(f) && !Support(f) && Regex.IsMatch(f.Name, "^[A-Z][A-Z0-9]*(_[A-Z0-9]+)*$") && f.Name.Length > 1)
				.GroupBy(f => ConstantCase(f.Name)).Where(g => g.Count() == 1 && g.Key != g.First().Name);
			foreach (var group in wanted) {
				var field = group.First();
				if (Claim([type], group.Key, new HashSet<ISymbol>(SymbolEqualityComparer.Default))) plan[Key(field)] = new(field.Name, group.Key, "constants", Key(field));
			}
		}
	}

	// ---- properties

	private ISymbol Root(ISymbol s) {
		s = s.OriginalDefinition;
		while (parent.TryGetValue(s, out var p) && !SymbolEqualityComparer.Default.Equals(p, s)) s = p;
		return s;
	}

	private void Join(ISymbol a, ISymbol b) {
		var x = Root(a);
		var y = Root(b);
		if (!SymbolEqualityComparer.Default.Equals(x, y)) parent[x] = y;
	}

	private static bool IsAccessor(IMethodSymbol m, out string property, out bool set) {
		var name = m.ExplicitInterfaceImplementations.Length > 0 ? m.ExplicitInterfaceImplementations[0].Name : m.Name;
		set = false;
		property = "";
		if (m.MethodKind is not (MethodKind.Ordinary or MethodKind.ExplicitInterfaceImplementation) || m.IsGenericMethod || m.IsExtensionMethod) return false;
		if (m.Parameters.Length == 0 && !m.ReturnsVoid && Regex.IsMatch(name, "^(Get|Is)[A-Z]")) property = name.StartsWith("Get") ? name[3..] : name;
		else if (m.Parameters is [{ RefKind: RefKind.None, IsParams: false }] && m.ReturnsVoid && Regex.IsMatch(name, "^Set[A-Z]")) (property, set) = (name[3..], true);
		return property.Length > 0 && !Regex.IsMatch(property, "^(Next|HashCode$|Type$|Enumerator$|Awaiter$|PinnableReference$|Result$)");
	}

	/// <summary>A method that moves something on when it is called is no property.</summary>
	private bool Moves(IMethodSymbol m, HashSet<IMethodSymbol> seen) {
		if (!seen.Add(m.OriginalDefinition)) return false;
		foreach (var reference in m.DeclaringSyntaxReferences) {
			var node = reference.GetSyntax();
			var model = compilation.GetSemanticModel(node.SyntaxTree);
			bool IsField(SyntaxNode e) => model.GetSymbolInfo(e).Symbol is IFieldSymbol;
			foreach (var n in node.DescendantNodes()) {
				if (n is PostfixUnaryExpressionSyntax p && p.Kind() is SyntaxKind.PostIncrementExpression or SyntaxKind.PostDecrementExpression && IsField(p.Operand)) return true;
				if (n is PrefixUnaryExpressionSyntax q && q.Kind() is SyntaxKind.PreIncrementExpression or SyntaxKind.PreDecrementExpression && IsField(q.Operand)) return true;
				if (n is AssignmentExpressionSyntax a && a.Kind() is not (SyntaxKind.SimpleAssignmentExpression or SyntaxKind.CoalesceAssignmentExpression) && IsField(a.Left)) return true;
				if (n is InvocationExpressionSyntax i) {
					if (i.Expression is MemberAccessExpressionSyntax access && access.Expression is not (ThisExpressionSyntax or BaseExpressionSyntax) && IsField(access.Expression)
							&& Regex.IsMatch(access.Name.Identifier.Text, "^(Next|Read|Poll|Take|Remove|Pop|Increment|Decrement|AddAndGet)")) return true;
					if (model.GetSymbolInfo(i).Symbol is IMethodSymbol called && (i.Expression is IdentifierNameSyntax || i.Expression is MemberAccessExpressionSyntax { Expression: ThisExpressionSyntax or BaseExpressionSyntax })
							&& called.DeclaringSyntaxReferences.Length > 0 && Moves(called, seen)) return true;
				}
			}
		}
		return false;
	}

	private void Properties() {
		var methods = types.SelectMany(t => t.GetMembers().OfType<IMethodSymbol>()).Where(m => !m.IsImplicitlyDeclared).ToList();
		// Metadata methods take part, so that a chain that reaches one is left alone.
		foreach (var type in types) {
			foreach (var m in type.GetMembers().OfType<IMethodSymbol>()) {
				if (m.OverriddenMethod is { } o) Join(m, o);
				foreach (var e in m.ExplicitInterfaceImplementations) Join(m, e);
				if (m.PartialImplementationPart is { } part) Join(m, part);
			}
			if (type.TypeKind == TypeKind.Interface) continue;
			foreach (var i in type.AllInterfaces)
				foreach (var member in i.GetMembers().OfType<IMethodSymbol>())
					if (type.FindImplementationForInterfaceMember(member) is IMethodSymbol implementation) Join(implementation, member);
		}
		var groups = new Dictionary<ISymbol, List<IMethodSymbol>>(SymbolEqualityComparer.Default);
		var all = methods.Cast<ISymbol>().Concat(parent.Keys).Concat(parent.Values).Distinct(SymbolEqualityComparer.Default).Cast<IMethodSymbol>();
		foreach (var m in all) (groups.TryGetValue(Root(m), out var list) ? list : groups[Root(m)] = new()).Add(m);
		var getters = new List<(string Name, List<IMethodSymbol> Members)>();
		var setters = new List<(string Name, List<IMethodSymbol> Members)>();
		foreach (var members in groups.Values) {
			var name = "";
			var set = false;
			var ok = members.All(m => {
				if (Support(m) || m.DeclaringSyntaxReferences.Length != 1 || m.IsExtern || m.IsAsync || m.PartialImplementationPart != null || m.PartialDefinitionPart != null || !IsAccessor(m, out var p, out var s)) return false;
				if (name != "" && (name != p || set != s)) return false;
				(name, set) = (p, s);
				return m.DeclaringSyntaxReferences[0].GetSyntax() is MethodDeclarationSyntax;
			});
			if (ok && members.Any(Exposed)) (set ? setters : getters).Add((name, members));
		}
		foreach (var (name, members) in getters.OrderBy(g => Key(g.Members[0]), StringComparer.Ordinal)) {
			if (members.Any(m => Moves(m, new(SymbolEqualityComparer.Default)))) continue;
			if (!Claim(members.Select(m => m.ContainingType).ToList(), name, new HashSet<ISymbol>(members, SymbolEqualityComparer.Default))) continue;
			var group = Key(members.OrderBy(m => Key(m), StringComparer.Ordinal).First());
			foreach (var m in members) plan[Key(m)] = new(m.Name, name, "properties", group);
			// The setter goes with it if the same types declare it, side by side, for the same type and the same eyes.
			foreach (var (_, setting) in setters.Where(s => s.Name == name && s.Members.Count == members.Count)) {
				var pairs = setting.All(s => members.Any(g => SymbolEqualityComparer.Default.Equals(g.ContainingType, s.ContainingType)
					&& SymbolEqualityComparer.IncludeNullability.Equals(g.ReturnType, s.Parameters[0].Type) && g.DeclaredAccessibility == s.DeclaredAccessibility
					&& g.IsStatic == s.IsStatic && g.IsVirtual == s.IsVirtual && g.IsOverride == s.IsOverride && g.IsAbstract == s.IsAbstract && g.IsSealed == s.IsSealed
					&& g.DeclaringSyntaxReferences[0].GetSyntax().Parent == s.DeclaringSyntaxReferences[0].GetSyntax().Parent));
				if (pairs && !setting.Any(s => Moves(s, new(SymbolEqualityComparer.Default))))
					foreach (var s in setting) plan[Key(s)] = new(s.Name, name, "setters", group);
			}
		}
	}
}

/// <summary>Writes one file with the new names.</summary>
sealed class Rewriter(SemanticModel model, Dictionary<string, Rename> renames, HashSet<string> introduced) : CSharpSyntaxRewriter(visitIntoStructuredTrivia: true) {
	/// <summary>Whether a name is one that documentation refers to, where nothing can be qualified or checked.</summary>
	private static bool InDocumentation(SyntaxNode node) => node.IsPartOfStructuredTrivia();

	public const string Binding = "meaning";

	/// <summary>What a name stands for, in words that do not change with the renaming of members.</summary>
	public static string Meaning(ISymbol s, string name) {
		if (s is IMethodSymbol { MethodKind: MethodKind.Constructor }) (s, name) = (s.ContainingType, s.ContainingType.Name);
		return (s is INamedTypeSymbol ? "type " : "member ") + (s.ContainingType is { } t ? t.Name + "." : s.ContainingNamespace?.ToDisplayString() + ".") + name;
	}

	/// <summary>Remembers what the name has to mean in the new code.</summary>
	private ExpressionSyntax Meant(ExpressionSyntax made, ISymbol? symbol, string name) {
		if (symbol is not (IFieldSymbol or IPropertySymbol or IMethodSymbol or INamedTypeSymbol)) return made;
		var meant = Meaning(symbol, name);
		// A type that has been renamed is checked by the compiler.
		return Of(symbol.ContainingType) is null ? made.WithAdditionalAnnotations(new SyntaxAnnotation(Binding, meant)) : made;
	}

	private Rename? Of(ISymbol? s) {
		if (s is null) return null;
		if (s is IMethodSymbol { ReducedFrom: { } from }) s = from;
		return renames.GetValueOrDefault(Planner.Key(s));
	}

	private ISymbol? Symbol(SyntaxNode node) {
		var info = model.GetSymbolInfo(node);
		return info.Symbol ?? info.CandidateSymbols.FirstOrDefault();
	}

	/// <summary>A name that stands alone is qualified where something nearer has the new one.</summary>
	private ExpressionSyntax Named(SimpleNameSyntax node, ISymbol symbol, string name) {
		var fresh = SyntaxFactory.IdentifierName(name).WithTriviaFrom(node);
		if (InDocumentation(node)) return fresh;
		var standing = Meant(fresh, symbol, name);
		if (node.Parent is MemberAccessExpressionSyntax m && m.Name == node || node.Parent is MemberBindingExpressionSyntax or QualifiedNameSyntax or NameColonSyntax or AliasQualifiedNameSyntax) return fresh;
		if (node.Parent is AssignmentExpressionSyntax { Parent: InitializerExpressionSyntax } a && a.Left == node) return fresh;
		if (symbol is ITypeSymbol || model.LookupSymbols(node.SpanStart, name: name).Length == 0) return standing;
		var owner = symbol.IsStatic ? symbol.ContainingType.ToMinimalDisplayString(model, node.SpanStart) : "this";
		return SyntaxFactory.ParseExpression(owner + "." + name).WithTriviaFrom(node);
	}

	public override SyntaxNode? VisitIdentifierName(IdentifierNameSyntax node) {
		var symbol = Symbol(node);
		if (symbol is IMethodSymbol { MethodKind: MethodKind.Constructor } made) symbol = made.ContainingType;
		var bare = !(node.Parent is MemberAccessExpressionSyntax m && m.Name == node || node.Parent is MemberBindingExpressionSyntax or QualifiedNameSyntax or NameColonSyntax or AliasQualifiedNameSyntax
			|| node.Parent is AssignmentExpressionSyntax { Parent: InitializerExpressionSyntax } assigned && assigned.Left == node);
		if (Of(symbol) is not { } r || node.Identifier.ValueText != r.Old) {
			if (!bare || symbol is null || node.IsVar || InDocumentation(node)) return node;
			// "Name.Member" where a property of the name is new: the type is then named in full.
			if (symbol is INamedTypeSymbol type && node.Parent is MemberAccessExpressionSyntax access && access.Expression == node && introduced.Contains(node.Identifier.ValueText)
					&& model.GetAliasInfo(node) is null && Hidden(node, type))
				return SyntaxFactory.ParseExpression("global::" + type.OriginalDefinition.ToDisplayString()).WithTriviaFrom(node);
			return Meant(node, symbol, symbol.Name);
		}
		if (r.Kind is "properties" or "setters") // The expression around it takes care of these.
			return InDocumentation(node) ? node.WithIdentifier(Renamed(node.Identifier, r.New)) : node;
		if (model.GetAliasInfo(node) is { } alias && alias.Name != r.Old) return node;
		return Named(node, symbol!, r.New);
	}

	/// <summary>Whether a type around the place gets a member of the name of the type that is not of that type.</summary>
	private bool Hidden(SyntaxNode at, INamedTypeSymbol type) {
		for (var around = model.GetEnclosingSymbol(at.SpanStart)?.ContainingType; around is not null; around = around.ContainingType)
			for (var t = around; t is not null; t = t.BaseType)
				foreach (var member in t.GetMembers().OfType<IMethodSymbol>())
					if (Of(member) is { Kind: "properties" } r && r.New == type.Name && !SymbolEqualityComparer.Default.Equals(member.ReturnType.OriginalDefinition, type.OriginalDefinition)) return true;
		return false;
	}

	public override SyntaxNode? VisitGenericName(GenericNameSyntax node) {
		var visited = (GenericNameSyntax)base.VisitGenericName(node)!;
		return Of(Symbol(node)) is { Kind: "interfaces" } r && node.Identifier.ValueText == r.Old
			? visited.WithIdentifier(SyntaxFactory.Identifier(r.New).WithTriviaFrom(visited.Identifier)) : visited;
	}

	/// <summary>"a.GetX" as "a.X", "GetX" as "X" or "this.X": null if the expression does not name an accessor.</summary>
	private (ExpressionSyntax Text, Rename R)? Accessor(ExpressionSyntax expression) {
		var name = expression switch { MemberAccessExpressionSyntax m => m.Name, MemberBindingExpressionSyntax b => b.Name, SimpleNameSyntax s => s, _ => null };
		if (name is null || Symbol(expression) is not IMethodSymbol method || Of(method) is not { Kind: "properties" or "setters" } r) return null;
		ExpressionSyntax made = expression switch {
			MemberAccessExpressionSyntax m => m.WithExpression((ExpressionSyntax)Visit(m.Expression)!).WithName(SyntaxFactory.IdentifierName(r.New).WithTriviaFrom(m.Name)),
			MemberBindingExpressionSyntax b => b.WithName(SyntaxFactory.IdentifierName(r.New).WithTriviaFrom(b.Name)),
			_ => Named(name, method, r.New)
		};
		return (made, r);
	}

	/// <summary>A reference to a method that is a property now has no parameters.</summary>
	public override SyntaxNode? VisitNameMemberCref(NameMemberCrefSyntax node) {
		var visited = (NameMemberCrefSyntax)base.VisitNameMemberCref(node)!;
		return Of(Symbol(node)) is { Kind: "properties" or "setters" } r ? visited.WithName(SyntaxFactory.IdentifierName(r.New).WithTriviaFrom(visited.Name)).WithParameters(null) : visited;
	}

	public override SyntaxNode? VisitInvocationExpression(InvocationExpressionSyntax node) {
		if (node.Expression is IdentifierNameSyntax { Identifier.Text: "nameof" } && node.ArgumentList.Arguments is [var only]) {
			if (Of(Symbol(only.Expression)) is { } renamed)
				return node.ReplaceNode(only.Expression, only.Expression.ReplaceTokens(only.Expression.DescendantTokens().Where(t => t.ValueText == renamed.Old), (t, _) => SyntaxFactory.Identifier(renamed.New).WithTriviaFrom(t)));
			return base.VisitInvocationExpression(node);
		}
		if (Accessor(node.Expression) is not { } a) return base.VisitInvocationExpression(node);
		if (a.R.Kind == "properties")
			return node.Parent is ExpressionStatementSyntax ? SyntaxFactory.ParseExpression("_ = " + a.Text.WithoutTrivia().ToFullString()).WithTriviaFrom(node) : a.Text.WithTriviaFrom(node);
		var value = (ExpressionSyntax)Visit(node.ArgumentList.Arguments[0].Expression)!;
		return SyntaxFactory.ParseExpression(a.Text.WithoutTrivia().ToFullString() + " = " + value.WithoutTrivia().ToFullString()).WithTriviaFrom(node);
	}

	/// <summary>A method that is handed on becomes a lambda.</summary>
	private SyntaxNode? HandedOn(ExpressionSyntax node) {
		if (InDocumentation(node)) return null;
		if (node.Parent is InvocationExpressionSyntax i && i.Expression == node) return null;
		if (node.Parent is MemberAccessExpressionSyntax m && m.Name == node || node.Parent is MemberBindingExpressionSyntax) return null;
		if (Accessor(node) is not { } a) return null;
		var lambda = a.R.Kind == "properties" ? "() => " + a.Text.WithoutTrivia() : "x => " + a.Text.WithoutTrivia() + " = x";
		return SyntaxFactory.ParseExpression("(" + lambda + ")").WithTriviaFrom(node);
	}

	public override SyntaxNode? Visit(SyntaxNode? node) =>
		node is (MemberAccessExpressionSyntax or IdentifierNameSyntax) and ExpressionSyntax e && HandedOn(e) is { } lambda ? lambda : base.Visit(node);

	public override SyntaxNode? VisitUsingDirective(UsingDirectiveSyntax node) {
		var visited = (UsingDirectiveSyntax)base.VisitUsingDirective(node)!;
		return node.Alias is { } alias && Of(Symbol(node.NamespaceOrType)) is { Kind: "interfaces" } r && alias.Name.Identifier.ValueText == r.Old
			? visited.WithAlias(visited.Alias!.WithName(SyntaxFactory.IdentifierName(Renamed(alias.Name.Identifier, r.New)).WithTriviaFrom(visited.Alias.Name))) : visited;
	}

	// ---- declarations

	private static SyntaxToken Renamed(SyntaxToken token, string name) => SyntaxFactory.Identifier(name).WithTriviaFrom(token);

	public override SyntaxNode? VisitInterfaceDeclaration(InterfaceDeclarationSyntax node) {
		var visited = (InterfaceDeclarationSyntax)Members(node, (InterfaceDeclarationSyntax)base.VisitInterfaceDeclaration(node)!);
		return Of(model.GetDeclaredSymbol(node)) is { } r ? visited.WithIdentifier(Renamed(visited.Identifier, r.New)) : visited;
	}

	public override SyntaxNode? VisitVariableDeclarator(VariableDeclaratorSyntax node) {
		var visited = (VariableDeclaratorSyntax)base.VisitVariableDeclarator(node)!;
		return node.Parent?.Parent is FieldDeclarationSyntax && Of(model.GetDeclaredSymbol(node)) is { } r ? visited.WithIdentifier(Renamed(visited.Identifier, r.New)) : visited;
	}

	public override SyntaxNode? VisitEnumMemberDeclaration(EnumMemberDeclarationSyntax node) {
		var visited = (EnumMemberDeclarationSyntax)base.VisitEnumMemberDeclaration(node)!;
		return Of(model.GetDeclaredSymbol(node)) is { } r ? visited.WithIdentifier(Renamed(visited.Identifier, r.New)) : visited;
	}

	public override SyntaxNode? VisitClassDeclaration(ClassDeclarationSyntax node) => Members(node, (ClassDeclarationSyntax)base.VisitClassDeclaration(node)!);
	public override SyntaxNode? VisitStructDeclaration(StructDeclarationSyntax node) => Members(node, (StructDeclarationSyntax)base.VisitStructDeclaration(node)!);
	public override SyntaxNode? VisitRecordDeclaration(RecordDeclarationSyntax node) => Members(node, (RecordDeclarationSyntax)base.VisitRecordDeclaration(node)!);

	/// <summary>Turns getters, with their setters, into properties. The members of the new type are still in the order of the old one.</summary>
	private TypeDeclarationSyntax Members(TypeDeclarationSyntax old, TypeDeclarationSyntax now) {
		var setters = new Dictionary<string, int>();
		for (var i = 0; i < old.Members.Count; i++)
			if (old.Members[i] is MethodDeclarationSyntax m && Of(model.GetDeclaredSymbol(m)) is { Kind: "setters" } r) setters[r.New] = i;
		var members = new List<MemberDeclarationSyntax>();
		var changed = false;
		for (var i = 0; i < old.Members.Count; i++) {
			var rename = old.Members[i] is MethodDeclarationSyntax m ? Of(model.GetDeclaredSymbol(m)) : null;
			if (rename is { Kind: "setters" }) {
				changed = true;
				continue;
			}
			if (rename is not { Kind: "properties" }) {
				members.Add(now.Members[i]);
				continue;
			}
			changed = true;
			MethodDeclarationSyntax? setter = setters.TryGetValue(rename.New, out var at) ? (MethodDeclarationSyntax)now.Members[at] : null;
			var parameter = setter is null ? null : ((MethodDeclarationSyntax)old.Members[at]).ParameterList.Parameters[0];
			members.Add(Property((MethodDeclarationSyntax)now.Members[i], rename.New, setter, parameter));
		}
		return changed ? now.WithMembers(SyntaxFactory.List(members)) : now;
	}

	private MemberDeclarationSyntax Property(MethodDeclarationSyntax get, string name, MethodDeclarationSyntax? set, ParameterSyntax? parameter) {
		var indent = get.GetLeadingTrivia().LastOrDefault(t => t.IsKind(SyntaxKind.WhitespaceTrivia)).ToString();
		var head = new StringBuilder();
		foreach (var list in get.AttributeLists) head.Append(list.WithoutTrivia().ToFullString()).Append('\n').Append(indent);
		foreach (var modifier in get.Modifiers) head.Append(modifier.Text).Append(' ');
		head.Append(get.ReturnType.WithoutTrivia().ToFullString()).Append(' ').Append(get.ExplicitInterfaceSpecifier?.WithoutTrivia().ToFullString()).Append(name);
		// A block moves one level in, unless a string in it goes over several lines.
		static string Indented(BlockSyntax block) {
			var text = block.WithoutTrivia().ToFullString();
			return block.DescendantTokens().Any(t => t.Text.Contains('\n')) ? text : text.Replace("\n", "\n\t").Replace("\n\t\n", "\n\n");
		}
		static string Body(MethodDeclarationSyntax m) => m.Body is { } block ? " " + Indented(block)
			: m.ExpressionBody is { } arrow ? " " + arrow.WithoutTrivia().ToFullString() + ";" : ";";
		string text;
		if (set is null) text = get.ExpressionBody is { } e ? $"{head} {e.WithoutTrivia()};" : get.Body is null ? $"{head} {{ get; }}" : $"{head} {{\n{indent}\tget{Body(get)}\n{indent}}}";
		else {
			// The parameter is "value" in an accessor.
			var was = parameter!.Identifier.ValueText;
			if (was != "value") set = set.ReplaceNodes(set.DescendantNodes().OfType<IdentifierNameSyntax>().Where(n => n.Identifier.ValueText == was
				&& !(n.Parent is MemberAccessExpressionSyntax m && m.Name == n)), (n, _) => SyntaxFactory.IdentifierName("value").WithTriviaFrom(n));
			text = get.Body is null && get.ExpressionBody is null ? $"{head} {{ get; set; }}" : $"{head} {{\n{indent}\tget{Body(get)}\n{indent}\tset{Body(set)}\n{indent}}}";
		}
		var member = SyntaxFactory.ParseMemberDeclaration(text, options: (CSharpParseOptions)get.SyntaxTree.Options)!;
		// What a method returns is the value of a property.
		var lead = SyntaxFactory.ParseLeadingTrivia(get.GetLeadingTrivia().ToFullString().Replace("<returns>", "<value>").Replace("</returns>", "</value>"));
		return member.WithLeadingTrivia(lead).WithTrailingTrivia(get.GetTrailingTrivia());
	}
}

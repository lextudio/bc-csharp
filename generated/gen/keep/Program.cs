// keep <src of the C# library> <output folder> <folder with rules.txt and edits-kept.txt> <folder for the logs> <folder of generated or own code>...
// Takes from the C# library what the converted one does not have: whole types, and members of converted types.
// A member stays only if it compiles without the private state of the class it was written for, and is visible outside or used, be it by the tests.
using System.Text;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using static Microsoft.CodeAnalysis.CSharp.SyntaxFactory;

string source = Path.GetFullPath(args[0]) + "/", target = args[1], logs = args[3] + "/kept";
var rules = File.ReadAllLines(args[2] + "/rules.txt").Where(l => l.Length > 2 && l[1] == ' ').GroupBy(l => l[0]).ToDictionary(g => g.Key, g => g.Select(l => l[2..].Trim()).ToHashSet());
bool Rule(char kind, string name) => rules.TryGetValue(kind, out var set) && set.Contains(name);
var options = new CSharpParseOptions(LanguageVersion.Preview, DocumentationMode.None, SourceCodeKind.Regular,
	["NETCOREAPP", "NETCOREAPP1_0_OR_GREATER", "NETCOREAPP2_0_OR_GREATER", "NETCOREAPP2_1_OR_GREATER", "NETCOREAPP3_0_OR_GREATER", "NETCOREAPP3_1_OR_GREATER", "NETSTANDARD1_0_OR_GREATER", "NETSTANDARD2_0_OR_GREATER", "NETSTANDARD2_1_OR_GREATER",
	 "NET5_0_OR_GREATER", "NET6_0_OR_GREATER", "NET7_0_OR_GREATER", "NET8_0_OR_GREATER", "NET9_0_OR_GREATER", "NET10_0_OR_GREATER"]);
CompilationUnitSyntax Read(string file, out SyntaxTree tree) { tree = CSharpSyntaxTree.ParseText(Edited(file), options, file); return tree.GetCompilationUnitRoot(); }

// Small corrections of files of the C# library: "@ file", then lines "- old" and "+ new"; each old text occurs exactly as often as the line says
var edits = new Dictionary<string, List<(string old, string now)>>();
{
	string file = null; var old = new List<string>(); var now = new List<string>();
	void Flush() { if (old.Count > 0) { if (!edits.TryGetValue(file, out var all)) edits[file] = all = []; all.Add((string.Join("\n", old), string.Join("\n", now))); } old.Clear(); now.Clear(); }
	foreach (string line in File.ReadAllLines(args[2] + "/edits-kept.txt")) {
		if (line.StartsWith("@ ")) { Flush(); file = line[2..]; }
		else if (line.StartsWith("- ")) { if (now.Count > 0) Flush(); old.Add(line[2..]); }
		else if (line.StartsWith("+")) now.Add(line.Length > 2 ? line[2..] : "");
		else Flush();
	}
	Flush();
}
var edited = new HashSet<string>();
string Edited(string file) {
	string text = File.ReadAllText(file);
	if (!file.StartsWith(source) || !edits.TryGetValue(file[source.Length..], out var all)) return text;
	edited.Add(file[source.Length..]);
	text = text.Replace("\r\n", "\n");
	foreach (var (old, now) in all) { if (!text.Contains(old)) throw new InvalidDataException($"{file}: not found: {old}"); text = text.Replace(old, now); }
	return text;
}

var defaults = new Dictionary<MemberDeclarationSyntax, MemberDeclarationSyntax>();

// What was converted
var have = new Dictionary<string, Known>();
var trees = new List<SyntaxTree>();
var hand = new List<string>();
foreach (string folder in args.Skip(4))
	foreach (string file in Directory.EnumerateFiles(folder, "*.cs", SearchOption.AllDirectories).Where(f => !f.Contains("/obj/")).Order()) {
		var root = Read(file, out var tree);
		// Here the file of the C# library is taken as it is
		if (Top(root).Any(t => Rule('H', Key(t)))) { hand.Add(file); continue; }
		trees.Add(tree);
		foreach (var type in root.DescendantNodes(n => n is not MemberDeclarationSyntax || n is BaseNamespaceDeclarationSyntax or TypeDeclarationSyntax).Where(n => n is BaseTypeDeclarationSyntax or DelegateDeclarationSyntax)) {
			string key = Key(type);
			if (!have.TryGetValue(key, out var known)) have[key] = known = new Known();
			if (type is not TypeDeclarationSyntax declaration) continue;
			known.IsInterface = type is InterfaceDeclarationSyntax;
			known.IsPartial = declaration.Modifiers.Any(SyntaxKind.PartialKeyword);
			foreach (var b in declaration.BaseList?.Types ?? default) known.Bases.Add(Name(b.Type));
			if (declaration.ParameterList != null) known.Signatures.Add(".ctor(" + Parameters(declaration.ParameterList) + ")");
			foreach (var member in declaration.Members) known.Add(member);
		}
	}
var bySimple = new Dictionary<string, Known>();
foreach (var (key, known) in have) bySimple.TryAdd(key[(key.LastIndexOf('.') + 1)..], known);
// Names of fields that are written in one way only, for the use from other classes
var everywhere = have.Values.SelectMany(k => k.Fields.Select(f => f.name)).GroupBy(Flat).ToDictionary(g => g.Key, g => g.Distinct().Count() == 1 ? g.First() : null);
File.WriteAllLines(logs + ".left.txt", hand);
Console.WriteLine($"converted: {trees.Count} files, {have.Count} types");

// What the C# library has more
var extra = new Dictionary<SyntaxTree, string>();
var spans = new List<(string file, UsingDirectiveSyntax[] usings, string key, TypeDeclarationSyntax type, MemberDeclarationSyntax member)>();
var later = new Dictionary<string, (string file, UsingDirectiveSyntax[] usings, string key, TypeDeclarationSyntax type, MemberDeclarationSyntax member)>();
int whole = 0, parts = 0, members = 0;
foreach (string file in Directory.EnumerateFiles(source, "*.cs", SearchOption.AllDirectories).Order()) {
	string name = file[source.Length..];
	if (name.StartsWith("AssemblyInfo") || Rule('F', name)) continue;
	var root = Read(file, out _);
	root = (CompilationUnitSyntax)new Plain().Visit(root);
	var remove = new List<SyntaxNode>();
	foreach (var type in Top(root)) {
		string key = Key(type);
		if (Rule('E', key)) { remove.Add(type); continue; }
		if (!have.TryGetValue(key, out var known)) { whole++; continue; }
		if (type is not TypeDeclarationSyntax declaration || !known.IsPartial) { remove.Add(type); continue; }
		Filter(declaration, known, remove, name, root);
	}
	foreach (var type in root.DescendantNodes().OfType<TypeDeclarationSyntax>()) if (have.TryGetValue(Key(type), out var known)) Learn(type, known);
	root = root.TrackNodes(remove.Concat(defaults.Keys));
	root = root.ReplaceNodes(defaults.Keys.Select(k => root.GetCurrentNode(k)).Where(k => k != null), (old, _) => defaults.First(d => root.GetCurrentNode(d.Key) == old).Value);
	root = root.RemoveNodes(remove.Select(k => root.GetCurrentNode(k)).Where(k => k != null), SyntaxRemoveOptions.KeepNoTrivia) ?? CompilationUnit();
	defaults.Clear();
	root = Renamed(root);
	root = Pruned(root);
	if (!Top(root).Any()) continue;
	var made = CSharpSyntaxTree.Create(root, options, target + "/" + name, Encoding.UTF8);
	extra[made] = name;
}
foreach (string unused in edits.Keys.Except(edited)) throw new InvalidDataException("no such file to edit: " + unused);
Console.WriteLine($"whole types: {whole}; files: {extra.Count}");

// What only the published interface asks for has a body, so that the converted classes need not have it
MemberDeclarationSyntax Default(MemberDeclarationSyntax m) {
	var no = ArrowExpressionClause(ParseExpression("throw new System.NotSupportedException()").WithLeadingTrivia(Space)).WithLeadingTrivia(Space);
	return m switch {
		MethodDeclarationSyntax { Body: null, ExpressionBody: null } d => d.WithExpressionBody(no),
		PropertyDeclarationSyntax { ExpressionBody: null } p when p.AccessorList.Accessors.Count == 1 && p.AccessorList.Accessors[0].IsKind(SyntaxKind.GetAccessorDeclaration) => p.WithAccessorList(null).WithExpressionBody(no).WithSemicolonToken(Token(SyntaxKind.SemicolonToken).WithTrailingTrivia(LineFeed)),
		_ => null
	};
}

void Filter(TypeDeclarationSyntax type, Known known, List<SyntaxNode> remove, string file, CompilationUnitSyntax root) {
	foreach (var member in type.Members) {
		if (member is BaseTypeDeclarationSyntax or DelegateDeclarationSyntax) {
			string key = Key(member);
			if (!have.TryGetValue(key, out var inner)) continue;
			if (member is TypeDeclarationSyntax nested && inner.IsPartial) Filter(nested, inner, remove, file, root); else remove.Add(member);
			continue;
		}
		if (known.IsInterface && !known.Has(member) && !IsSpan(member) && Default(member) is { } body) { defaults[member] = body; continue; }
		// The converted class does more in its method with arrays, so the one with spans has to call that
		bool gone = known.IsInterface || known.Has(member) || HasState(member) || member is MethodDeclarationSyntax called && IsSpan(member) && Rule('A', Key(type) + " " + called.Identifier.Text);
		if (gone) remove.Add(member);
		if (IsSpan(member) && !known.Has(member)) { var one = (file, root.Usings.ToArray(), Key(type), type, member); if (gone) spans.Add(one); else later[Title(member)] = one; }
	}
}

// Which field is which: both return it from a member of the same name, or it is the only one of its type
void Learn(TypeDeclarationSyntax type, Known known) {
	var fields = type.Members.OfType<FieldDeclarationSyntax>().Where(f => !f.Modifiers.Any(SyntaxKind.StaticKeyword) && !f.Modifiers.Any(SyntaxKind.ConstKeyword)).SelectMany(f => f.Declaration.Variables.Select(v => (name: v.Identifier.Text, type: Name(f.Declaration.Type)))).ToList();
	foreach (var member in type.Members)
		if (Returned(member) is { } mine && fields.Any(f => f.name == mine.field) && known.Returns.TryGetValue(mine.member, out string theirs) && theirs != mine.field) known.Learned.TryAdd(mine.field, theirs);
	foreach (var field in fields) {
		if (known.Learned.ContainsKey(field.name) || field.type is "int" or "bool" or "byte[]" or "byte" or "long" or "string" or "uint" or "ulong" or "int[]" or "object") continue;
		string plain = field.name.StartsWith("m_") ? field.name[2..] : field.name;
		if (known.Names.Contains(field.name) || known.Names.Contains(plain) || fields.Count(f => f.type == field.type) != 1) continue;
		var same = known.Fields.Where(f => f.type == field.type).ToList();
		if (same.Count == 1 && !fields.Any(f => f.name.TrimStart('m', '_').Equals(same[0].name.TrimStart('@', 'm', '_'), StringComparison.OrdinalIgnoreCase))) known.Learned[field.name] = same[0].name;
	}
}

static string Flat(string name) => name.TrimStart('@').Replace("_", "").ToLowerInvariant();

// A private field m_x of the C# library is x in the converted class
CompilationUnitSyntax Renamed(CompilationUnitSyntax root) {
	var tokens = new Dictionary<SyntaxToken, string>();
	foreach (var type in root.DescendantNodes(n => n is CompilationUnitSyntax or BaseNamespaceDeclarationSyntax or TypeDeclarationSyntax).OfType<TypeDeclarationSyntax>()) {
		Known known = null;
		for (SyntaxNode at = type; at is TypeDeclarationSyntax && known == null; at = at.Parent) known = have.GetValueOrDefault(Key(at));
		if (known == null) continue;
		Dictionary<string, string> names = [], exact = [];
		var seen = new HashSet<Known>();
		for (var at = known; at != null && seen.Add(at); at = at.Bases.Where(b => !(b.Length > 1 && b[0] == 'I' && char.IsUpper(b[1]))).Select(b => bySimple.GetValueOrDefault(b)).FirstOrDefault(b => b != null))
			foreach (string n in at.Names) { names.TryAdd(Flat(n), n); exact.TryAdd(n.TrimStart('@'), n); }
		// f and F are two fields
		string Own(string name) => exact.GetValueOrDefault(name) ?? names.GetValueOrDefault(Flat(name));
		foreach (var member in type.Members.Where(m => m is not TypeDeclarationSyntax))
			foreach (var token in member.DescendantTokens().Where(t => t.IsKind(SyntaxKind.IdentifierToken))) if (known.Learned.TryGetValue(token.Text, out string to)) tokens[token] = Field(type, member, token, to);
		foreach (var member in type.Members.Where(m => m is not TypeDeclarationSyntax))
			foreach (var token in member.DescendantTokens().Where(t => t.IsKind(SyntaxKind.IdentifierToken) && t.Text.StartsWith("m_"))) if (!tokens.ContainsKey(token) && !names.ContainsValue(token.Text) && (Own(token.Text[2..]) is { } to || token.Parent.Parent is MemberAccessExpressionSyntax { Expression: not ThisExpressionSyntax } access && access.Name == token.Parent && everywhere.TryGetValue(Flat(token.Text[2..]), out to) && to != null)) tokens[token] = Field(type, member, token, to);
	}
	root = root.ReplaceTokens(tokens.Keys, (old, now) => Identifier(now.LeadingTrivia, tokens[old], now.TrailingTrivia));
	return tokens.Values.Any(t => t.Contains('.')) ? CSharpSyntaxTree.ParseText(root.ToFullString(), options).GetCompilationUnitRoot() : root;
}

static string Field(TypeDeclarationSyntax type, MemberDeclarationSyntax member, SyntaxToken token, string to) =>
	token.Parent is IdentifierNameSyntax && Covered(member, to) && !(token.Parent.Parent is MemberAccessExpressionSyntax m && m.Name == token.Parent) ? (member.Modifiers.Any(SyntaxKind.StaticKeyword) ? type.Identifier.Text : "this") + "." + to : to;

// A parameter or variable has the name that a field gets
static bool Covered(MemberDeclarationSyntax member, string name) => member.DescendantNodes().Any(n => n switch {
	ParameterSyntax p => p.Identifier.Text == name, VariableDeclaratorSyntax v => v.Identifier.Text == name && v.Parent.Parent is not BaseFieldDeclarationSyntax,
	SingleVariableDesignationSyntax d => d.Identifier.Text == name, ForEachStatementSyntax f => f.Identifier.Text == name, _ => false }) ||
	name == "value" && member is BasePropertyDeclarationSyntax;

bool HasState(MemberDeclarationSyntax member) => member switch {
	FieldDeclarationSyntax f => !f.Modifiers.Any(SyntaxKind.StaticKeyword) && !f.Modifiers.Any(SyntaxKind.ConstKeyword),
	EventFieldDeclarationSyntax => true,
	PropertyDeclarationSyntax p => !p.Modifiers.Any(SyntaxKind.StaticKeyword) && !p.Modifiers.Any(SyntaxKind.AbstractKeyword) && p.ExpressionBody == null && p.AccessorList.Accessors.All(a => a.Body == null && a.ExpressionBody == null),
	ConstructorDeclarationSyntax { Identifier.Text: var n, Body.Statements.Count: 0 } when n.EndsWith("Exception") => false,
	ConstructorDeclarationSyntax c => c.Modifiers.Any(SyntaxKind.StaticKeyword) || c.Initializer?.ThisOrBaseKeyword.IsKind(SyntaxKind.ThisKeyword) != true,
	DestructorDeclarationSyntax => true,
	_ => member.Modifiers.Any(SyntaxKind.AbstractKeyword)
};

bool IsSpan(MemberDeclarationSyntax member) => member is BaseMethodDeclarationSyntax m && m.ParameterList.Parameters.Any(p => p.Type is GenericNameSyntax { Identifier.Text: "Span" or "ReadOnlySpan" });

// The parts of converted types that are left: partial, with their interfaces only
CompilationUnitSyntax Pruned(CompilationUnitSyntax root) {
	var gone = root.DescendantNodes(n => n is CompilationUnitSyntax or BaseNamespaceDeclarationSyntax or TypeDeclarationSyntax).OfType<TypeDeclarationSyntax>().Where(t => have.ContainsKey(Key(t)) && !HasContent(t)).ToList();
	root = root.RemoveNodes(gone, SyntaxRemoveOptions.KeepNoTrivia) ?? CompilationUnit();
	var namespaces = root.Members.OfType<BaseNamespaceDeclarationSyntax>().Where(n => n.Members.Count == 0).ToList();
	root = root.RemoveNodes(namespaces, SyntaxRemoveOptions.KeepNoTrivia) ?? CompilationUnit();
	var known = root.DescendantNodes(n => n is CompilationUnitSyntax or BaseNamespaceDeclarationSyntax or TypeDeclarationSyntax).OfType<TypeDeclarationSyntax>().Where(t => have.ContainsKey(Key(t))).ToDictionary(t => t, t => have[Key(t)]);
	return root.ReplaceNodes(known.Keys, (old, now) => {
		var k = known[old];
		var bases = (old.BaseList?.Types ?? default).Where(b => { string n = Name(b.Type); return n.Length > 1 && n[0] == 'I' && char.IsUpper(n[1]) && !k.Bases.Contains(n) && !n.StartsWith("ICloneable"); }).ToArray();
		var modifiers = now.Modifiers.Where(m => m.IsKind(SyntaxKind.PublicKeyword) || m.IsKind(SyntaxKind.InternalKeyword) || m.IsKind(SyntaxKind.ProtectedKeyword) || m.IsKind(SyntaxKind.PrivateKeyword)).Where(_ => false).ToList();
		if (!old.Modifiers.Any(SyntaxKind.PartialKeyword) || true) modifiers.Add(Token(SyntaxKind.PartialKeyword).WithTrailingTrivia(Space));
		if (old.Modifiers.Any(SyntaxKind.UnsafeKeyword)) modifiers.Insert(0, Token(SyntaxKind.UnsafeKeyword).WithTrailingTrivia(Space));
		var made = now.WithoutLeadingTrivia().WithAttributeLists(default).WithModifiers(TokenList(modifiers)).WithKeyword(now.Keyword.WithLeadingTrivia());
		made = made.WithBaseList(bases.Length == 0 ? null : BaseList(SeparatedList(bases.Select(b => b.WithoutTrivia()))).NormalizeWhitespace().WithTrailingTrivia(ElasticLineFeed));
		if (bases.Length == 0) made = made.WithIdentifier(made.Identifier.WithTrailingTrivia(ElasticLineFeed));
		return made.WithLeadingTrivia(old.GetLeadingTrivia().Where(t => t.IsKind(SyntaxKind.WhitespaceTrivia)).TakeLast(1));
	});
}
bool HasContent(TypeDeclarationSyntax t) => t.Members.Any(m => m is not TypeDeclarationSyntax n || !have.ContainsKey(Key(n)) || HasContent(n));

// Compile, take out what does not, again
string runtime = Path.GetDirectoryName(typeof(object).Assembly.Location);
var references = Directory.EnumerateFiles(runtime, "*.dll").Where(f => Path.GetFileName(f) is { } n && (n.StartsWith("System.") || n.StartsWith("Microsoft.Win32") || n is "netstandard.dll" or "mscorlib.dll") && !n.Contains("Native")).Select(f => { try { System.Reflection.AssemblyName.GetAssemblyName(f); return MetadataReference.CreateFromFile(f); } catch { return null; } }).Where(r => r != null).ToList();
var compilation = CSharpCompilation.Create("BouncyCastle.Cryptography", trees.Concat(extra.Keys).Append(CSharpSyntaxTree.ParseText("[assembly: System.Runtime.CompilerServices.InternalsVisibleTo(\"BouncyCastle.Crypto.Tests\")]", options)), references, new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, allowUnsafe: true, concurrentBuild: true, warningLevel: 0));
var log = new List<string>();
string testSource = source + "../test/src", testProject = args[2] + "/../test/BouncyCastle.Crypto.Tests.csproj", leftOut = File.ReadAllText(testProject);
var tests = Directory.EnumerateFiles(testSource, "*.cs", SearchOption.AllDirectories).Order(StringComparer.Ordinal).Where(f => !leftOut.Contains("src/" + Path.GetRelativePath(testSource, f).Replace('\\', '/')))
	.Concat(Directory.EnumerateFiles(Path.GetDirectoryName(testProject), "*.cs")).Select(f => CSharpSyntaxTree.ParseText(File.ReadAllText(f), options, f)).ToList();
Dictionary<string, List<bool>> first = null;
AddSpans(0);
for (int round = 1; round <= 40; round++) {
	var errors = compilation.GetDiagnostics().Where(d => d.Severity == DiagnosticSeverity.Error).ToList();
	var remove = new Dictionary<SyntaxTree, HashSet<SyntaxNode>>();
	int left = 0, taken = 0;
	void Take(SyntaxTree tree, SyntaxNode node, Diagnostic because) {
		if (!remove.TryGetValue(tree, out var set)) remove[tree] = set = [];
		if (set.Add(node)) { taken++; if (node is MemberDeclarationSyntax && later.Remove(Title(node), out var one)) spans.Add(one); log.Add($"{extra[tree]}\t{Title(node)}\t{because.Id}: {because.GetMessage()}"); }
	}
	var open = new List<string>();
	foreach (var error in errors) {
		var tree = error.Location.SourceTree;
		if (tree != null && extra.ContainsKey(tree)) {
			var node = tree.GetRoot().FindNode(error.Location.SourceSpan, false, true);
			SyntaxNode found = null;
			foreach (var at in node.AncestorsAndSelf()) {
				// A namespace of which nothing is left
				if (at is UsingDirectiveSyntax { Alias: null } && error.Id is ("CS0234" or "CS0246")) { found = at; break; }
				if (at is BaseTypeSyntax && at.Parent.Parent is TypeDeclarationSyntax o && have.ContainsKey(Key(o))) { found = at; break; }
				if (at is MemberDeclarationSyntax m && at.Parent is TypeDeclarationSyntax owner && have.ContainsKey(Key(owner)) && !(m is BaseTypeDeclarationSyntax && have.ContainsKey(Key(m)))) { found = m; break; }
				// A type that nobody outside sees goes with its errors
				if (at is MemberDeclarationSyntax w && at.Parent is TypeDeclarationSyntax t && !have.ContainsKey(Key(t)) && !t.AncestorsAndSelf().OfType<BaseTypeDeclarationSyntax>().Last().Modifiers.Any(SyntaxKind.PublicKeyword) && t.AncestorsAndSelf().OfType<BaseTypeDeclarationSyntax>().Last().Modifiers.Any(SyntaxKind.StaticKeyword)) { found = w; break; }
				if (at is TypeDeclarationSyntax p && have.ContainsKey(Key(p))) { if (p.BaseList != null) found = p.BaseList; break; }
			}
			if (found != null) { Take(tree, found, error); continue; }
		}
		else if (error.Id is "CS0121" or "CS0229" or "CS0104" or "CS0111" or "CS0102" or "CS0128") {
			// A new overload that makes a call in converted code unclear
			var names = System.Text.RegularExpressions.Regex.Matches(error.GetMessage(), @"'([\w.<>, ]+?)\.(\w+)[(']").Select(m => (type: m.Groups[1].Value.Split('.')[^1].Split('<')[0], name: m.Groups[2].Value)).ToHashSet();
			bool any = false;
			foreach (var t in extra.Keys)
				foreach (var m in t.GetRoot().DescendantNodes(n => n is not MemberDeclarationSyntax || n is BaseNamespaceDeclarationSyntax or TypeDeclarationSyntax).OfType<MethodDeclarationSyntax>())
					if (m.Parent is TypeDeclarationSyntax o && names.Contains((o.Identifier.Text, m.Identifier.Text)) && have.ContainsKey(Key(o))) { Take(t, m, error); any = true; }
			if (any) continue;
		}
		left++;
		open.Add((tree == null ? "" : tree.FilePath + ":" + (error.Location.GetLineSpan().StartLinePosition.Line + 1) + ": ") + error.Id + ": " + error.GetMessage());
	}
	Console.WriteLine($"round {round}: {errors.Count} errors, taken out {taken}, open {left}");
	File.WriteAllLines(logs + ".open.txt", open.Order());
	if (taken == 0 && spans.Count == 0) { if (Loops() + Unused() == 0) break; continue; }
	if (spans.Count > 0) AddSpans(round);
	foreach (var (tree, nodes) in remove) {
		var root = tree.GetCompilationUnitRoot().RemoveNodes(nodes, SyntaxRemoveOptions.KeepNoTrivia) ?? CompilationUnit();
		// A list of interfaces must not stay empty
		root = root.ReplaceNodes(root.DescendantNodes().OfType<TypeDeclarationSyntax>().Where(t => t.BaseList is { Types.Count: 0 }), (_, t) => t.WithBaseList(null));
		root = Pruned2(root);
		string name = extra[tree]; extra.Remove(tree);
		if (!Top(root).Any()) { compilation = compilation.RemoveSyntaxTrees(tree); continue; }
		var made = CSharpSyntaxTree.Create(root, options, tree.FilePath, Encoding.UTF8);
		extra[made] = name;
		compilation = compilation.ReplaceSyntaxTree(tree, made);
	}
}
static bool Hidden(ISymbol mine) {
	if (mine.ContainingType.TypeKind != TypeKind.Class) return false;
	for (var t = mine.ContainingType.BaseType; t != null && t.SpecialType != SpecialType.System_Object; t = t.BaseType)
		foreach (var other in t.GetMembers(mine.Name))
			if (other.Kind == mine.Kind && !other.IsStatic && other.DeclaredAccessibility != Accessibility.Private && other.Locations.Any(l => l.IsInSource) && (mine is not IMethodSymbol a || other is IMethodSymbol b && a.Parameters.Length == b.Parameters.Length && a.Parameters.Zip(b.Parameters).All(p => p.First.RefKind == p.Second.RefKind && SymbolEqualityComparer.Default.Equals(p.First.Type, p.Second.Type)))) return true;
	return false;
}
// A member that called another overload in the C# library must not call itself, when the other one is not here
int Loops() {
	int gone = 0;
	foreach (var tree in extra.Keys.ToList()) {
		var model = compilation.GetSemanticModel(tree);
		var nodes = new HashSet<SyntaxNode>();
		foreach (var member in tree.GetRoot().DescendantNodes().OfType<MethodDeclarationSyntax>().Where(m => m.Parent is TypeDeclarationSyntax o && have.ContainsKey(Key(o)))) {
			var self = model.GetDeclaredSymbol(member);
			int at = 0;
			foreach (var call in Calls(member)) {
				if (SymbolEqualityComparer.Default.Equals(model.GetSymbolInfo(call).Symbol?.OriginalDefinition, self) && !Original(member, at)) { nodes.Add(member); log.Add($"{extra[tree]}\t{Title(member)}\tLOOP: would call itself"); }
				at++;
			}
		}
		// A member that would silently cover the converted one of a base class, which the C# library does not have there
		foreach (var member in tree.GetRoot().DescendantNodes().OfType<MemberDeclarationSyntax>().Where(m => m is MethodDeclarationSyntax or PropertyDeclarationSyntax && m.Parent is TypeDeclarationSyntax o && have.ContainsKey(Key(o))))
			if (!member.Modifiers.Any(k => k.IsKind(SyntaxKind.StaticKeyword) || k.IsKind(SyntaxKind.OverrideKeyword) || k.IsKind(SyntaxKind.NewKeyword) || k.IsKind(SyntaxKind.PrivateKeyword)) && model.GetDeclaredSymbol(member) is { } mine && Hidden(mine)) { nodes.Add(member); log.Add($"{extra[tree]}\t{Title(member)}\tHIDES: a member of the base class"); }
		// The made overload with a span calls the one with arrays, which the converted code overrides itself
		if (!extra[tree].StartsWith("spans"))
			foreach (var member in tree.GetRoot().DescendantNodes().OfType<MethodDeclarationSyntax>().Where(m => IsSpan(m) && m.Modifiers.Any(SyntaxKind.OverrideKeyword) && m.Parent is TypeDeclarationSyntax o && have.ContainsKey(Key(o))))
				if (model.GetDeclaredSymbol(member)?.OverriddenMethod?.DeclaringSyntaxReferences.FirstOrDefault()?.SyntaxTree is { } from && extra.TryGetValue(from, out string made0) && made0.StartsWith("spans")) { nodes.Add(member); log.Add($"{extra[tree]}\t{Title(member)}\tSPAN: the base class passes it on"); }
		if (nodes.Count == 0) continue;
		gone += nodes.Count;
		var root = Pruned2(tree.GetCompilationUnitRoot().RemoveNodes(nodes, SyntaxRemoveOptions.KeepNoTrivia) ?? CompilationUnit());
		string name = extra[tree]; extra.Remove(tree);
		if (!Top(root).Any()) { compilation = compilation.RemoveSyntaxTrees(tree); continue; }
		var made = CSharpSyntaxTree.Create(root, options, tree.FilePath, Encoding.UTF8);
		extra[made] = name;
		compilation = compilation.ReplaceSyntaxTree(tree, made);
	}
	Console.WriteLine($"members that would call themselves: {gone}");
	return gone;
}
// What nobody outside sees and nobody here uses: the converted code has its own way to do the same
int Unused() {
	var nodes = new Dictionary<ISymbol, SyntaxNode>(SymbolEqualityComparer.Default);
	var uses = new Dictionary<ISymbol, HashSet<ISymbol>>(SymbolEqualityComparer.Default);
	var open = new Stack<ISymbol>();
	// The tests look inside as well
	var check = CSharpCompilation.Create("BouncyCastle.Crypto.Tests", tests, [.. references, compilation.ToMetadataReference()], new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, warningLevel: 0));
	var models = compilation.SyntaxTrees.Select(t => (t, m: compilation.GetSemanticModel(t))).Concat(tests.Select(t => (t, m: check.GetSemanticModel(t)))).ToDictionary(t => t.t, t => t.m);
	foreach (var tree in extra.Keys)
		foreach (var node in tree.GetRoot().DescendantNodes(n => n is CompilationUnitSyntax or BaseNamespaceDeclarationSyntax or TypeDeclarationSyntax).OfType<MemberDeclarationSyntax>()) {
			if (node is BaseNamespaceDeclarationSyntax || node is TypeDeclarationSyntax && have.ContainsKey(Key(node))) continue;
			var declared = node is BaseFieldDeclarationSyntax f ? f.Declaration.Variables.Select(v => models[tree].GetDeclaredSymbol(v)).ToList() : [models[tree].GetDeclaredSymbol(node)];
			if (declared.All(CanGo)) foreach (var one in declared) nodes[one] = node;
		}
	foreach (var (tree, model) in models)
		foreach (var name in tree.GetRoot().DescendantNodes().Where(n => n is SimpleNameSyntax or ConstructorInitializerSyntax or BaseObjectCreationExpressionSyntax or ElementAccessExpressionSyntax or BinaryExpressionSyntax or AssignmentExpressionSyntax or CastExpressionSyntax or PrefixUnaryExpressionSyntax)) {
			var info = model.GetSymbolInfo(name);
			foreach (var symbol in info.Symbol != null ? [info.Symbol] : info.CandidateSymbols.ToArray()) {
				var used = Definition(symbol);
				if (!nodes.ContainsKey(used) && !(used.ContainingType is { } t && nodes.ContainsKey(Definition(t)))) continue;
				ISymbol by = null;
				if (extra.ContainsKey(tree)) foreach (var at in name.Ancestors().OfType<MemberDeclarationSyntax>()) {
					var declared = at is BaseFieldDeclarationSyntax f ? model.GetDeclaredSymbol(f.Declaration.Variables[0]) : at is BaseNamespaceDeclarationSyntax ? null : model.GetDeclaredSymbol(at);
					if (declared != null && nodes.ContainsKey(declared)) { by = declared; break; }
				}
				if (by == null) open.Push(used); else { if (!uses.TryGetValue(by, out var all)) uses[by] = all = new(SymbolEqualityComparer.Default); all.Add(used); }
			}
		}
	var reached = new HashSet<ISymbol>(SymbolEqualityComparer.Default);
	while (open.TryPop(out var symbol)) {
		if (!reached.Add(symbol)) continue;
		if (symbol.ContainingType is { } type) open.Push(Definition(type));
		foreach (var next in uses.GetValueOrDefault(symbol) ?? []) open.Push(next);
		// All variables of one declaration stay together
		if (symbol is IFieldSymbol && nodes.TryGetValue(symbol, out var node) && node is BaseFieldDeclarationSyntax f) foreach (var v in f.Declaration.Variables) open.Push(models[v.SyntaxTree].GetDeclaredSymbol(v));
	}
	var gone = nodes.Where(n => !reached.Contains(n.Key)).Select(n => n.Value).ToHashSet();
	gone.RemoveWhere(n => n.Ancestors().Any(gone.Contains));
	foreach (var group in gone.GroupBy(n => n.SyntaxTree).ToList()) {
		foreach (var node in group) log.Add($"{extra[group.Key]}\t{Title(node)}\tUNUSED");
		var root = Pruned2(group.Key.GetCompilationUnitRoot().RemoveNodes(group, SyntaxRemoveOptions.KeepNoTrivia) ?? CompilationUnit());
		string name = extra[group.Key]; extra.Remove(group.Key);
		if (!Top(root).Any()) { compilation = compilation.RemoveSyntaxTrees(group.Key); continue; }
		var made = CSharpSyntaxTree.Create(root, options, group.Key.FilePath, Encoding.UTF8);
		extra[made] = name;
		compilation = compilation.ReplaceSyntaxTree(group.Key, made);
	}
	Console.WriteLine($"not used: {gone.Count}");
	return gone.Count;

	static ISymbol Definition(ISymbol symbol) => symbol is IMethodSymbol { ReducedFrom: { } from } ? from.OriginalDefinition : symbol.OriginalDefinition;
	bool Visible(ISymbol symbol) { for (var at = symbol; at != null && at is not INamespaceSymbol; at = at.ContainingSymbol) if (at.DeclaredAccessibility is not (Accessibility.Public or Accessibility.Protected or Accessibility.ProtectedOrInternal)) return false; return true; }
	bool CanGo(ISymbol symbol) {
		if (symbol == null || Visible(symbol)) return false;
		if (symbol is INamedTypeSymbol) return true;
		if (symbol.IsOverride || symbol.IsAbstract || symbol.IsVirtual || symbol.ContainingType.TypeKind is TypeKind.Interface or TypeKind.Enum) return false;
		if (symbol is IMethodSymbol { MethodKind: not (MethodKind.Ordinary or MethodKind.Constructor) } || symbol is IMethodSymbol { MethodKind: MethodKind.Constructor, Parameters.Length: 0 }) return false;
		// Members of whole types stay with them where the layout or an interface may ask for them
		if (symbol is IFieldSymbol { IsStatic: false } && symbol.ContainingType.IsValueType) return false;
		return !symbol.ContainingType.AllInterfaces.SelectMany(i => i.GetMembers()).Any(m => SymbolEqualityComparer.Default.Equals(symbol.ContainingType.FindImplementationForInterfaceMember(m), symbol));
	}
}
static List<InvocationExpressionSyntax> Calls(MethodDeclarationSyntax m) => m.DescendantNodes().OfType<InvocationExpressionSyntax>().Where(c => (c.Expression as SimpleNameSyntax ?? (c.Expression as MemberAccessExpressionSyntax)?.Name)?.Identifier.Text == m.Identifier.Text).ToList();
bool Original(MethodDeclarationSyntax member, int at) {
	if (first == null) {
		first = [];
		var all = CSharpCompilation.Create("First", Directory.EnumerateFiles(source, "*.cs", SearchOption.AllDirectories).Select(f => CSharpSyntaxTree.ParseText(File.ReadAllText(f), options, f)), references, new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, allowUnsafe: true));
		foreach (var tree in all.SyntaxTrees) {
			var model = all.GetSemanticModel(tree);
			foreach (var m in tree.GetRoot().DescendantNodes().OfType<MethodDeclarationSyntax>()) {
				var calls = Calls(m);
				if (calls.Count == 0) continue;
				var self = model.GetDeclaredSymbol(m);
				first[Title(m)] = calls.Select(c => SymbolEqualityComparer.Default.Equals(model.GetSymbolInfo(c).Symbol?.OriginalDefinition, self)).ToList();
			}
		}
	}
	return !first.TryGetValue(Title(member), out var known) || at >= known.Count || known[at];
}
CompilationUnitSyntax Pruned2(CompilationUnitSyntax root) {
	var gone = root.DescendantNodes(n => n is CompilationUnitSyntax or BaseNamespaceDeclarationSyntax or TypeDeclarationSyntax).OfType<TypeDeclarationSyntax>().Where(t => have.ContainsKey(Key(t)) && !HasContent(t) && t.BaseList == null).ToList();
	root = root.RemoveNodes(gone, SyntaxRemoveOptions.KeepNoTrivia) ?? CompilationUnit();
	return root.RemoveNodes(root.Members.OfType<BaseNamespaceDeclarationSyntax>().Where(n => n.Members.Count == 0), SyntaxRemoveOptions.KeepNoTrivia) ?? CompilationUnit();
}

// Overloads with spans that call the converted method with arrays
void AddSpans(int round) {
	int made = 0, none = 0;
	foreach (var file in spans.GroupBy(s => s.file)) {
		var text = new StringBuilder();
		foreach (var u in file.First().usings) text.Append(u.WithoutTrivia().NormalizeWhitespace().ToFullString()).Append('\n');
		bool any = false;
		foreach (var type in file.GroupBy(s => s.key)) {
			var known = have[type.Key];
			var body = new StringBuilder();
			foreach (var (_, _, _, owner, member) in type) {
				string one = Forward((BaseMethodDeclarationSyntax)member, known);
				if (one == null) { none++; log.Add($"{file.Key}\t{Title(member)}\tno method with arrays"); } else { body.Append(one); made++; }
			}
			if (body.Length == 0) continue;
			any = true;
			var chain = type.First().type.AncestorsAndSelf().OfType<TypeDeclarationSyntax>().Reverse().ToList();
			text.Append("namespace " + type.First().type.Ancestors().OfType<BaseNamespaceDeclarationSyntax>().First().Name.WithoutTrivia() + " {\n");
			foreach (var c in chain) text.Append("partial " + (have[Key(c)].IsInterface ? "interface " : "class ") + c.Identifier.Text + c.TypeParameterList + " {\n");
			text.Append(body);
			foreach (var c in chain) text.Append("}\n");
			text.Append("}\n");
		}
		if (!any) continue;
		string name = (round == 0 ? "spans/" : $"spans{round}/") + file.Key;
		var tree = CSharpSyntaxTree.ParseText(text.ToString(), options, target + "/" + name, Encoding.UTF8);
		extra[tree] = name;
		compilation = compilation.AddSyntaxTrees(tree);
	}
	spans.Clear();
	Console.WriteLine($"overloads with spans: {made}, without a method to call: {none}");
}

string Forward(BaseMethodDeclarationSyntax m, Known known) {
	var list = m.ParameterList.Parameters;
	string name = m is ConstructorDeclarationSyntax ? ".ctor" : m is MethodDeclarationSyntax d && d.ExplicitInterfaceSpecifier == null && d.TypeParameterList == null ? d.Identifier.Text : null;
	if (name == null) return null;
	foreach (string signature in known.Signatures.Where(s => s.StartsWith(name + "("))) {
		var types = signature[(name.Length + 1)..^1].Split(',', StringSplitOptions.RemoveEmptyEntries);
		var calls = Match(list, 0, types, 0);
		if (calls == null) continue;
		string head = string.Join(", ", list.Select(p => p.Modifiers + (p.Modifiers.Count > 0 ? " " : "") + p.Type.WithoutTrivia() + " " + p.Identifier.Text));
		if (m is ConstructorDeclarationSyntax c) return $"\t{Visible(m)}{c.Identifier.Text}({head}) : this({string.Join(", ", calls.Select(x => x.Replace("$", ".ToArray()")))}) {{ }}\n";
		var method = (MethodDeclarationSyntax)m;
		var outs = list.Where(p => p.Type is GenericNameSyntax { Identifier.Text: "Span" }).ToList();
		string result = method.ReturnType.WithoutTrivia().ToString();
		var body = new StringBuilder();
		foreach (var p in list.Where(p => p.Type is GenericNameSyntax { Identifier.Text: "Span" or "ReadOnlySpan" })) body.Append($"\t\tvar {p.Identifier.Text}_ = {p.Identifier.Text}.ToArray();\n");
		string call = name + "(" + string.Join(", ", calls.Select(x => x.Replace("$", "_"))) + ")";
		body.Append("\t\t" + (result == "void" ? "" : "var result_ = ") + call + ";\n");
		foreach (var p in outs) body.Append($"\t\t{p.Identifier.Text}_.CopyTo({p.Identifier.Text});\n");
		if (result != "void") body.Append("\t\treturn result_;\n");
		string kind = known.IsInterface ? "" : Visible(m) + (m.Modifiers.Any(SyntaxKind.StaticKeyword) ? "static " : m.Modifiers.Any(SyntaxKind.AbstractKeyword) || m.Modifiers.Any(SyntaxKind.VirtualKeyword) ? "virtual " : "");
		return $"\t{kind}{result} {name}({head}) {{\n{body}\t}}\n";
	}
	return null;
}
// How the parameters with spans become these with arrays, null: they do not
List<string> Match(SeparatedSyntaxList<ParameterSyntax> list, int i, string[] types, int j) {
	if (i == list.Count) return j == types.Length ? [] : null;
	if (j == types.Length) return null;
	var p = list[i]; string id = p.Identifier.Text;
	if (p.Type is GenericNameSyntax { Identifier.Text: "Span" or "ReadOnlySpan" } g) {
		if (types[j] != Name(g.TypeArgumentList.Arguments[0]) + "[]") return null;
		if (j + 2 < types.Length && types[j + 1] == "int" && types[j + 2] == "int" && Match(list, i + 1, types, j + 3) is { } a) return [id + "$", "0", id + ".Length", .. a];
		if (j + 1 < types.Length && types[j + 1] == "int" && Match(list, i + 1, types, j + 2) is { } b) return [id + "$", "0", .. b];
		if (Match(list, i + 1, types, j + 1) is { } c) return [id + "$", .. c];
		return null;
	}
	if (types[j] != Type(p)) return null;
	string before = p.Modifiers.Any(SyntaxKind.OutKeyword) ? "out " : p.Modifiers.Any(SyntaxKind.RefKeyword) ? "ref " : "";
	return Match(list, i + 1, types, j + 1) is { } rest ? [before + id, .. rest] : null;
}
static string Visible(MemberDeclarationSyntax m) => string.Concat(m.Modifiers.Where(x => x.Kind() is SyntaxKind.PublicKeyword or SyntaxKind.InternalKeyword or SyntaxKind.ProtectedKeyword or SyntaxKind.PrivateKeyword).Select(x => x.Text + " "));

if (Directory.Exists(target)) Directory.Delete(target, true);
foreach (var (tree, name) in extra) {
	string to = target + "/" + name;
	Directory.CreateDirectory(Path.GetDirectoryName(to));
	File.WriteAllText(to, tree.GetRoot().ToFullString());
	foreach (var t in tree.GetRoot().DescendantNodes().OfType<TypeDeclarationSyntax>().Where(t => have.ContainsKey(Key(t)))) { parts++; members += t.Members.Count(m => !(m is TypeDeclarationSyntax n && have.ContainsKey(Key(n)))); }
}
File.WriteAllLines(logs + ".log.txt", log);
Console.WriteLine($"written: {extra.Count} files, {parts} converted types with {members} members of their own");

partial class Program {
internal static IEnumerable<MemberDeclarationSyntax> Top(CompilationUnitSyntax root) => root.DescendantNodes(n => n is CompilationUnitSyntax or BaseNamespaceDeclarationSyntax).OfType<MemberDeclarationSyntax>().Where(m => m is BaseTypeDeclarationSyntax or DelegateDeclarationSyntax);
internal static string Title(SyntaxNode node) => node switch {
	MethodDeclarationSyntax m => Key(m.Parent) + "." + m.Identifier.Text + "(" + Parameters(m.ParameterList) + ")",
	BaseTypeDeclarationSyntax or DelegateDeclarationSyntax => Key(node),
	MemberDeclarationSyntax m => (m.Parent is BaseTypeDeclarationSyntax ? Key(m.Parent) : "") + "." + m.WithoutTrivia().ToString().Split('\n')[0].Trim(),
	_ => node.ToString().Split('\n')[0]
};
internal static string Key(SyntaxNode node) {
	var all = new List<string>();
	for (var at = node; at != null; at = at.Parent)
		if (at is TypeDeclarationSyntax t) all.Add(t.Identifier.Text + (t.TypeParameterList is { } l ? "`" + l.Parameters.Count : ""));
		else if (at is EnumDeclarationSyntax e) all.Add(e.Identifier.Text);
		else if (at is DelegateDeclarationSyntax d) all.Add(d.Identifier.Text + (d.TypeParameterList is { } k ? "`" + k.Parameters.Count : ""));
		else if (at is BaseNamespaceDeclarationSyntax n) all.Add(n.Name.ToString().Trim());
	all.Reverse();
	return string.Join(".", all);
}
internal static string Parameters(BaseParameterListSyntax list) => string.Join(",", list.Parameters.Select(Type));
internal static string Type(ParameterSyntax p) => (p.Modifiers.Any(SyntaxKind.OutKeyword) || p.Modifiers.Any(SyntaxKind.RefKeyword) ? "&" : "") + Name(p.Type);
internal static (string member, string field)? Returned(MemberDeclarationSyntax m) {
	(string name, ExpressionSyntax value) = m switch {
		PropertyDeclarationSyntax { ExpressionBody: { } e } p => (p.Identifier.Text, e.Expression),
		PropertyDeclarationSyntax { AccessorList: { } l } p when l.Accessors.FirstOrDefault(a => a.IsKind(SyntaxKind.GetAccessorDeclaration)) is { } get => (p.Identifier.Text, get.ExpressionBody?.Expression ?? Only(get.Body)),
		MethodDeclarationSyntax { ParameterList.Parameters.Count: 0 } d => (d.Identifier.Text, d.ExpressionBody?.Expression ?? Only(d.Body)),
		_ => (null, null)
	};
	if (value is MemberAccessExpressionSyntax { Expression: ThisExpressionSyntax } t) value = t.Name;
	return name != null && value is IdentifierNameSyntax i ? (name, i.Identifier.Text) : null;
}
internal static ExpressionSyntax Only(BlockSyntax body) => body is { Statements: [ReturnStatementSyntax r] } ? r.Expression : null;
internal static string Name(TypeSyntax type) => type switch {
	NullableTypeSyntax n => Name(n.ElementType),
	ArrayTypeSyntax a => Name(a.ElementType) + string.Concat(a.RankSpecifiers.Select(r => "[" + new string(',', r.Rank - 1) + "]")),
	QualifiedNameSyntax q => Name(q.Right),
	AliasQualifiedNameSyntax q => Name(q.Name),
	GenericNameSyntax g => g.Identifier.Text + "<" + string.Join(",", g.TypeArgumentList.Arguments.Select(Name)) + ">",
	IdentifierNameSyntax i => i.Identifier.Text switch { "Object" => "object", "String" => "string", "Int32" => "int", "Byte" => "byte", "Boolean" => "bool", "Int64" => "long", "Char" => "char", var x => x },
	null => "",
	_ => type.WithoutTrivia().ToString()
};

}

class Known {
	public bool IsInterface, IsPartial;
	public readonly Dictionary<string, string> Returns = [], Learned = [];
	public readonly List<(string name, string type)> Fields = [];
	public readonly HashSet<string> Bases = [], Names = [], Signatures = [];
	static string Name(MemberDeclarationSyntax m) => m switch { MethodDeclarationSyntax d => d.Identifier.Text, PropertyDeclarationSyntax p => p.Identifier.Text, EventDeclarationSyntax e => e.Identifier.Text, _ => null };
	static string Signature(MemberDeclarationSyntax m) => m switch {
		MethodDeclarationSyntax d => (d.ExplicitInterfaceSpecifier is { } x ? x.Name + "." : "") + d.Identifier.Text + (d.TypeParameterList is { } t ? "`" + t.Parameters.Count : "") + "(" + Call(d.ParameterList) + ")",
		ConstructorDeclarationSyntax c => (c.Modifiers.Any(SyntaxKind.StaticKeyword) ? "static" : "") + ".ctor(" + Call(c.ParameterList) + ")",
		IndexerDeclarationSyntax i => "this[" + Call(i.ParameterList) + "]",
		OperatorDeclarationSyntax o => "operator" + o.OperatorToken.Text + "(" + Call(o.ParameterList) + ")",
		ConversionOperatorDeclarationSyntax o => "to" + o.Type + "(" + Call(o.ParameterList) + ")",
		_ => null
	};
	static string Call(BaseParameterListSyntax list) => Program.Parameters(list);
	public void Add(MemberDeclarationSyntax m) {
		if (Program.Returned(m) is { } one) Returns.TryAdd(one.member, one.field);
		if (m is FieldDeclarationSyntax { } g && !g.Modifiers.Any(SyntaxKind.StaticKeyword) && !g.Modifiers.Any(SyntaxKind.ConstKeyword)) foreach (var v in g.Declaration.Variables) Fields.Add((v.Identifier.Text, Program.Name(g.Declaration.Type)));
		if (m is FieldDeclarationSyntax f) foreach (var v in f.Declaration.Variables) Names.Add(v.Identifier.Text);
		else if (Signature(m) is { } s) { Signatures.Add(s); if (m is MethodDeclarationSyntax d && d.ExplicitInterfaceSpecifier == null) Names.Add(d.Identifier.Text + "()"); }
		else if (Name(m) is { } n) Names.Add(n);
	}
	public bool Has(MemberDeclarationSyntax m) {
		if (m is FieldDeclarationSyntax f) return f.Declaration.Variables.Any(v => Names.Contains(v.Identifier.Text) || Names.Contains(v.Identifier.Text + "()"));
		if (Signature(m) is { } s) return Signatures.Contains(s) || m is MethodDeclarationSyntax d && d.ExplicitInterfaceSpecifier == null && Names.Contains(d.Identifier.Text);
		return Name(m) is { } n && (Names.Contains(n) || Names.Contains(n + "()"));
	}
}

// Takes out the directives: what is not compiled is gone already
class Plain() : CSharpSyntaxRewriter(true) {
	public override SyntaxTrivia VisitTrivia(SyntaxTrivia trivia) => trivia.IsDirective || trivia.IsKind(SyntaxKind.DisabledTextTrivia) ? default : base.VisitTrivia(trivia);
}

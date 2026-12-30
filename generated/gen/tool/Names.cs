using System.Text.RegularExpressions;

// Pairs the types and members of the converted library with those of the published one. The converter reads the result:
//   N package namespace         T type published        A acronym spelling       M type member published
//   P type method property      R type method parameters published types         D type method/count 1: has a body in the interface
//   I type method 1: stays protected internal            V type 1, V type method/count 1: is public, though not in Java
// rules.txt has what cannot be found out here.
sealed partial class Names {
	readonly OrderedDictionary<string, Surface.Type> java, published;
	readonly HashSet<string> visible;
	readonly string[][] members;
	readonly ILookup<char, string[]> rules;

	readonly Dictionary<string, string> types = [], own, words;
	readonly HashSet<string> taken = [], never;
	Dictionary<string, string> namespaces = [];
	readonly Dictionary<string, Counter> acronyms = [];
	readonly Dictionary<(string type, string member), string> renamed = [], properties = [];
	readonly Dictionary<(string type, string member, string parameters), string[]> retyped = [];
	readonly List<(string type, string member, int count)> bodies = [];

	// Counts, and remembers what came first
	sealed class Counter {
		readonly OrderedDictionary<string, int> counts = [];
		public void Add(string key) => counts[key] = counts.GetValueOrDefault(key) + 1;
		public string Top => counts.MaxBy(c => c.Value).Key;
	}

	public Names(string javaFile, string membersFile, string publishedFile, string everyFile, string rulesFile) {
		published = Surface.Read(publishedFile);
		visible = [.. published.Keys];
		foreach (var (name, type) in Surface.Read(everyFile)) if (name.StartsWith("Org.") && !name.Contains('<')) published.TryAdd(name, type);
		java = [];
		foreach (var (name, type) in Surface.Read(javaFile)) if (name.StartsWith("Org.BouncyCastle")) java[name] = type;
		members = [.. File.ReadLines(membersFile).Select(l => l.Split('\t'))];
		rules = File.ReadLines(rulesFile).Where(l => l.Length > 2 && l[1] == ' ').ToLookup(l => l[0], l => l[2..].Split((char[])null, StringSplitOptions.RemoveEmptyEntries));
		own = rules['S'].ToDictionary(r => r[0], r => r[1]);
		words = rules['W'].ToDictionary(r => r[0], r => r[1]);
		never = [.. rules['X'].Select(r => r[0])];
		PairTypes(); FindAcronyms(); PairMembers(); KeepApart(); Move(); Retype(); FindBodies();
	}

	static string Outer(string name) => name[..Math.Max(0, name.LastIndexOf('.'))];
	static string Inner(string name) => name[(name.LastIndexOf('.') + 1)..];
	static string Low(string name) => name.Replace('+', '.').Replace("_", "").ToLowerInvariant();
	// 3411_94 is 3411x94
	static string Plain(string name) => Digits().Replace(name.ToLowerInvariant(), "").Replace("_", "");
	[GeneratedRegex(@"(?<=\d)[x_](?=\d)")] private static partial Regex Digits();
	[GeneratedRegex(@"[A-Z][A-Z0-9]+(?![a-z])|[A-Z][A-Z0-9]*(?=[A-Z][a-z])")] private static partial Regex Acronym();
	static bool IsTest(string name) => Regex.IsMatch(Outer(name), @"\.Test(\.|$)") || name.StartsWith("Org.BouncyCastle.Test") || name.Contains(".Util.Test.");

	static string[] Space(string name) => [.. Outer(name).ToLowerInvariant().Split('.').Skip(2).Select(p => p switch { "util" => "utilities", "params" => "parameters", _ => p })];

	static double Closeness(string a, string b) {
		string[] x = Space(a), y = Space(b);
		return x.Intersect(y).Count() * 2 - Math.Abs(x.Length - y.Length) - (x.Except(y).Count() + y.Except(x).Count()) * .1;
	}

	static IEnumerable<string> Variants(string name) {
		name = Low(name);
		yield return name;
		if (name.EndsWith("utils")) yield return name[..^5] + "utilities";
		if (name.EndsWith("util")) yield return name[..^4] + "utilities";
		if (name.StartsWith("asn1")) yield return "der" + name[4..];
		if (name == "tbscertlist") yield return "tbscertificatelist";
	}

	// The namespace that belongs to the package of a type
	string Namespace(string name) {
		string at = Outer(name), rest = "";
		while (!namespaces.ContainsKey(at) && at.Contains('.')) { rest = "." + Inner(at) + rest; at = Outer(at); }
		return namespaces.GetValueOrDefault(at, at) + rest;
	}

	void Pair(string name, string partner) { types[name] = partner; taken.Add(partner); }

	void CountNamespaces(bool all) {
		var counters = new Dictionary<string, Counter>();
		foreach (var (a, b) in types) {
			if (!all && a.Contains(".Internal.")) continue;
			if (!counters.TryGetValue(Outer(a), out var c)) counters[Outer(a)] = c = new();
			c.Add(Outer(b));
		}
		namespaces = counters.ToDictionary(c => c.Key, c => c.Value.Top);
	}

	void PairTypes() {
		foreach (var r in rules['T']) {
			if (!java.ContainsKey(r[0]) || !published.ContainsKey(r[1])) throw new InvalidDataException($"rules: T {r[0]} {r[1]}: there is no such type.");
			Pair(r[0], r[1]);
		}
		var byName = new Dictionary<string, List<string>>();
		void Index(string key, string name) { if (!byName.TryGetValue(key, out var all)) byName[key] = all = []; all.Add(name); }
		foreach (var (name, type) in published) {
			string s = Inner(name);
			Index(Low(s), name);
			if (type.Kind == "interface" && Regex.IsMatch(s, "^I[A-Z]")) Index(Low(s)[1..], name);
		}
		// First the visible types, then the others; each time the same names first, then the similar ones
		for (int round = 0; round < 4; round++) {
			if (round == 2) CountNamespaces(true);
			var found = new List<(int word, bool isInternal, double far, string name, string partner)>();
			foreach (string name in java.Keys) {
				if (IsTest(name) || types.ContainsKey(name) || own.ContainsKey(name)) continue;
				var variants = Variants(Inner(name)).ToList();
				variants = round % 2 == 0 ? variants[..1] : variants[1..];
				for (int word = 0; word < variants.Count; word++)
					foreach (string partner in byName.GetValueOrDefault(variants[word]) ?? []) {
						string kind = published[partner].Kind;
						if (never.Contains(partner) || kind == "enum" || kind == "interface" && java[name].Kind != "interface") continue;
						if (Closeness(name, partner) <= 0 && Space(name).Length > 0) continue;
						// What is not public has the same name only in the namespace that belongs to the package
						if (!visible.Contains(partner) && (round < 2 || !SameSpace(partner, name))) continue;
						found.Add((word, name.Contains(".Internal."), -Closeness(name, partner), name, partner));
					}
			}
			foreach (var (_, _, _, name, partner) in found.OrderBy(f => f.word).ThenBy(f => f.isInternal).ThenBy(f => f.far).ThenBy(f => f.name, StringComparer.Ordinal).ThenBy(f => f.partner, StringComparer.Ordinal))
				if (!types.ContainsKey(name) && !taken.Contains(partner)) Pair(name, partner);
		}
		CountNamespaces(false);

		bool SameSpace(string partner, string name) => Outer(partner).ToLowerInvariant().Replace(".utilities", ".util") == Namespace(name).ToLowerInvariant().Replace(".utilities", ".util");
	}

	void FindAcronyms() {
		foreach (var (a, b) in types) {
			string x = Inner(a).Split('+')[^1], y = Inner(b).Split('+')[^1];
			if (published[b].Kind == "interface" && y.Equals("i" + x, StringComparison.OrdinalIgnoreCase)) y = y[1..];
			if (!x.Equals(y, StringComparison.OrdinalIgnoreCase)) continue;
			foreach (Match m in Acronym().Matches(x)) {
				if (m.Length < 2) continue;
				if (!acronyms.TryGetValue(m.Value, out var c)) acronyms[m.Value] = c = new();
				c.Add(y.Substring(m.Index, m.Length));
			}
		}
	}

	void PairMembers() {
		foreach (var (a, b) in types) {
			var theirs = published[b].Members;
			var named = new Dictionary<string, string>();
			foreach (var m in theirs) if (m.Kind == "property" && m.Parameters == "") named[m.Name.ToLowerInvariant()] = m.Name;
			foreach (var m in java[a].Members) {
				if (m.Kind != "method") continue;
				string word = words.GetValueOrDefault($"{m.Name.ToLowerInvariant()}/{m.Count}");
				if (word != null && theirs.Any(x => x.Kind == "method" && x.Name == word)) renamed[(a, $"{m.Name}/{m.Count}")] = word;
				if (m.Count > 0) continue;
				string plain = Plain(m.Name);
				IEnumerable<string> tries = [.. word == null ? [] : new[] { word.ToLowerInvariant() }, plain, .. new[] { "get", "is", "has" }.Where(plain.StartsWith).Select(z => plain[z.Length..]), "is" + plain];
				if (tries.FirstOrDefault(named.ContainsKey) is { } property) properties[(a, m.Name)] = named[property];
			}
		}
		foreach (var (a, b) in types) {
			var mine = published[b].Members.Where(m => m.Kind != "ctor").Select(m => (m.Kind, m.Name)).Distinct().ToLookup(m => Plain(m.Name));
			var ours = java[a].Members.Select(m => m.Name).ToHashSet();
			foreach (var m in java[a].Members) {
				if (m.Kind == "ctor") continue;
				// Of two spellings the one that Java does not have is the current one, and the other is out of date
				string to = mine[Plain(m.Name)].Where(x => (x.Kind == "field") == (m.Kind == "field")).Select(x => x.Name).OrderBy(x => x == m.Name ? 1 : ours.Contains(x) ? 2 : 0).FirstOrDefault();
				if (to != null && to != m.Name) renamed[(a, m.Name)] = to;
				if (m.Kind == "field" && to == null)
					foreach (string x in new[] { "m_" + m.Name, "m" + m.Name[..1].ToUpperInvariant() + m.Name[1..] })
						if (mine[Plain(x)].Contains(("field", x))) renamed[(a, m.Name)] = x;
			}
		}
		foreach (var r in rules['M']) {
			if (!types.TryGetValue(r[0], out string partner)) throw new InvalidDataException($"rules: M {r[0]}: there is no such type.");
			renamed[(r[0], r[1])] = r[2];
			if (!r[1].EndsWith("/0")) continue;
			string method = r[1][..^2];
			properties.Remove((r[0], method));
			foreach (var m in published[partner].Members) if (m.Kind == "property" && (r[2] == "Get" + m.Name || r[2] == "Is" + m.Name)) properties[(r[0], method)] = m.Name;
		}
	}

	// Two Java names must not become one: the closest keeps the published name
	void KeepApart() {
		foreach (string a in types.Keys) {
			var byNew = new OrderedDictionary<string, List<string>>();
			foreach (var (kind, name) in java[a].Members.Where(m => m.Kind != "ctor").Select(m => (m.Kind, m.Name)).Distinct()) {
				string to = renamed.GetValueOrDefault((a, name), name);
				if (!byNew.TryGetValue(to, out var all)) byNew[to] = all = [];
				all.Add(name);
			}
			foreach (var (to, names) in byNew) {
				if (names.Distinct().Count() < 2) continue;
				string keep = names.Contains(to) ? to : names.OrderByDescending(n => n.Zip(to).Count(c => c.First == c.Second)).ThenBy(n => n.Length).ThenBy(n => n, StringComparer.Ordinal).First();
				foreach (string n in names) if (n != keep) renamed.Remove((a, n));
			}
		}
	}

	// A type without a partner must not get the name of a published one
	void Move() {
		foreach (var (a, b) in own) types[a] = b;
		var have = types.Values.ToHashSet();
		foreach (var (a, type) in java) {
			if (types.ContainsKey(a) || a.Contains('+')) continue;
			string name = (type.Kind == "interface" ? "I" : "") + Acronym().Replace(Inner(a), m => acronyms.TryGetValue(m.Value, out var c) ? c.Top : m.Length < 3 ? m.Value : m.Value[0] + m.Value[1..].ToLowerInvariant());
			string full = Published(Outer(a)) + "." + name;
			if (have.Contains(full)) {
				full = Published(Outer(Outer(a))) + "." + Inner(Outer(a)) + "." + name;
				if (have.Contains(full)) full += "_";
				types[a] = full;
				Console.WriteLine($"moved: {a} to {full}");
			}
			have.Add(full);
		}

		string Published(string space) => namespaces.TryGetValue(space, out string to) ? to : !space.Contains('.') ? space : Published(Outer(space)) + "." + Inner(space);
	}

	static readonly Dictionary<string, string> Simple = new() {
		["byte"] = "System.Byte", ["int"] = "System.Int32", ["long"] = "System.Int64", ["short"] = "System.Int16", ["char"] = "System.Char", ["boolean"] = "System.Boolean", ["void"] = "System.Void",
		["float"] = "System.Single", ["double"] = "System.Double", ["java.lang.String"] = "System.String", ["java.lang.Object"] = "System.Object", ["java.math.BigInteger"] = "Org.BouncyCastle.Math.BigInteger",
		["java.security.SecureRandom"] = "Org.BouncyCastle.Security.SecureRandom", ["java.io.InputStream"] = "Org.BouncyCastle.Sharpen.InputStream", ["java.io.OutputStream"] = "Org.BouncyCastle.Sharpen.OutputStream", ["java.util.Date"] = "Org.BouncyCastle.Sharpen.Date"
	};
	static readonly Dictionary<string, (string type, string word)> Unsigned = new() { ["System.Int32"] = ("System.UInt32", "uint"), ["System.Int64"] = ("System.UInt64", "ulong"), ["System.Int16"] = ("System.UInt16", "ushort") };
	static readonly HashSet<string> Near = ["Org.BouncyCastle.Asn1.IAsn1Convertible", "Org.BouncyCastle.Asn1.Asn1Encodable", "Org.BouncyCastle.Asn1.Asn1Object"];
	static readonly HashSet<(string, string)> Again = [("Org.BouncyCastle.Asn1.X500.X500Name", "Org.BouncyCastle.Asn1.X509.X509Name"), ("Org.BouncyCastle.Asn1.X509.Extensions", "Org.BouncyCastle.Asn1.X509.X509Extensions")];
	static readonly string[] Many = ["IList", "ICollection", "IEnumerable", "IReadOnlyCollection"];
	static readonly Dictionary<string, string[]> Lists = new() {
		["java.util.Vector"] = Many, ["java.util.Hashtable"] = ["IDictionary"], ["java.util.Enumeration"] = ["IEnumerable"], ["java.util.Iterator"] = ["IEnumerable"], ["java.util.List"] = Many,
		["java.util.Collection"] = Many, ["java.util.Set"] = ["ISet"], ["java.lang.Iterable"] = ["IEnumerable"]
	};
	static readonly Dictionary<(string, string), string> Wrapped = new() {
		[("byte[]", "Org.BouncyCastle.Asn1.Asn1OctetString")] = "O:", [("byte[]", "Org.BouncyCastle.Asn1.DerBitString")] = "B:", [("java.math.BigInteger", "Org.BouncyCastle.Asn1.DerInteger")] = "N:"
	};

	readonly Dictionary<string, HashSet<string>> above = [];
	HashSet<string> enums;

	// All that a type is, too
	HashSet<string> Above(string name) {
		if (above.TryGetValue(name, out var all)) return all;
		all = [];
		var open = new Stack<string>([name]);
		while (open.TryPop(out string at))
			if (published.TryGetValue(at, out var type)) foreach (string b in type.Bases.Select(b => b.Split('<')[0])) if (all.Add(b)) open.Push(b);
		return above[name] = all;
	}

	string Same(string javaType) => Simple.GetValueOrDefault(javaType) ?? types.GetValueOrDefault(javaType) ?? javaType;

	// How a Java type becomes the published one: null: it does not; "": it is the same; else the published type, with a letter for the way
	string Shape(string from, string to, bool result) {
		var list = Regex.Match(to, @"^System\.Collections\.Generic\.(\w+)<");
		if (Lists.TryGetValue(from, out string[] fit)) return list.Success && fit.Contains(list.Groups[1].Value) ? "L:" + to : null;
		if (list.Success) return null;
		if (Wrapped.TryGetValue((from, to), out string way)) return way + to;
		string arrays = "";
		while (from.EndsWith("[]") && to.EndsWith("[]")) { from = from[..^2]; to = to[..^2]; arrays += "[]"; }
		string x = Same(from);
		if (x == "Org.BouncyCastle.Asn1.ASN1BitString") x = "Org.BouncyCastle.Asn1.DerBitString";
		if (x == to || x == "Org.BouncyCastle.Asn1.IAsn1Convertible" && to == "Org.BouncyCastle.Asn1.Asn1Encodable") return "";
		if (!result && Above(to).Contains(x) || result && Above(x).Contains(to)) return "";
		if (arrays == "" && Again.Contains((x, to))) return "G:" + to;
		if (result && arrays == "" && Above(to).Contains(x) && x != "System.Object") return "C:" + to;
		if (Near.Contains(x) && Near.Contains(to)) return "";
		if (Unsigned.TryGetValue(x, out var unsigned) && to == unsigned.type) return unsigned.word + arrays;
		if (arrays != "") return null;
		if (x == "System.Int32" && enums.Contains(to)) return "E:" + to;
		if (x is "Org.BouncyCastle.Sharpen.InputStream" or "Org.BouncyCastle.Sharpen.OutputStream" && to == "System.IO.Stream") return to;
		return x != "Org.BouncyCastle.Sharpen.Date" ? null : to == "System.DateTime" ? to : to == "System.Nullable<System.DateTime>" ? "System.DateTime?" : null;
	}

	static string[] Split(string parameters) => parameters == "" ? [] : Regex.IsMatch(parameters, "<[^>]*,") ? [.. Regex.Matches(parameters, @"[^,<]+(?:<[^>]*>)?(?:\[\])*").Select(m => m.Value)] : parameters.Split(',');

	// Types of parameters and results: what the published method has where Java has another type
	void Retype() {
		var partners = types.Values.ToHashSet(); var simple = java.Keys.Select(n => Low(Inner(n))).ToHashSet();
		enums = [.. published.Where(p => p.Key.EndsWith("KeyParameters+Format") || p.Value.Kind == "enum" && !p.Key.Contains('+') && !partners.Contains(p.Key) && !simple.Contains(Low(Inner(p.Key)))).Select(p => p.Key)];
		var resulting = new OrderedDictionary<(string type, string name), List<(string member, string parameters)>>();
		foreach (string[] m in members) {
			string a = m[0], name = m[1], parameters = m[2], result = m[3], now = m[4];
			if (!types.TryGetValue(a, out string partner) || !published.TryGetValue(partner, out var theirs)) continue;
			if (!resulting.TryGetValue((a, now == "" ? name : now), out var all)) resulting[(a, now == "" ? name : now)] = all = [];
			all.Add((name, parameters));
			string[] mine = parameters == "" ? [] : parameters.Split(',');
			(int changed, int different, bool other) least = (int.MaxValue, 0, false); string[] best = null;
			foreach (var t in theirs.Members) {
				if (t.Kind == "field" || (t.Kind == "ctor") != (name == ".ctor") || t.Kind != "ctor" && t.Name != now || t.Kind == "property" && parameters != "") continue;
				string[] want = Split(t.Parameters);
				if (want.Length != mine.Length) continue;
				string[] shapes = [.. mine.Zip(want, (x, y) => Shape(x, y, false))];
				if (shapes.Contains(null)) continue;
				string returned = t.Kind == "ctor" ? "" : Shape(result, t.Result, true);
				var cost = (shapes.Count(s => s != ""), mine.Zip(want).Count(p => Same(p.First) != p.Second), returned == null);
				if (best == null || cost.CompareTo(least) < 0) (least, best) = (cost, [.. shapes, returned ?? ""]);
			}
			if (best != null && best.Any(s => s != "")) retyped[(a, name, parameters)] = best;
		}
		// Two methods must not get the same parameters
		foreach (var ((a, _), all) in resulting) {
			var seen = new HashSet<string>();
			foreach (var (member, parameters) in all.OrderBy(m => retyped.ContainsKey((a, m.member, m.parameters)))) {
				string[] shapes = retyped.GetValueOrDefault((a, member, parameters)), mine = parameters == "" ? [] : parameters.Split(',');
				string signature = string.Join(";", mine.Select((p, i) => shapes == null || shapes[i] == "" ? Same(p) : shapes[i] is [_, ':', ..] ? shapes[i][2..] : shapes[i]));
				if (!seen.Add(signature) && shapes != null) { retyped.Remove((a, member, parameters)); Console.WriteLine($"as in Java: {a}.{member}({parameters})"); }
			}
		}
	}

	// What a Java interface asks for and the published one does not
	void FindBodies() {
		var asked = new Dictionary<string, HashSet<(string, int)>>();
		HashSet<(string, int)> Asked(string name) {
			if (asked.TryGetValue(name, out var all)) return all;
			asked[name] = all = [];
			if (!published.TryGetValue(name, out var type)) return all;
			foreach (var m in type.Members) all.Add((m.Name, m.Count));
			foreach (string b in type.Interfaces) all.UnionWith(Asked(b));
			return all;
		}
		foreach (string[] m in members)
			if (java.TryGetValue(m[0], out var type) && type.Kind == "interface" && types.TryGetValue(m[0], out string partner) && published.TryGetValue(partner, out var theirs) && theirs.Kind == "interface" && !Asked(partner).Contains((m[4], Surface.Count(m[2]))))
				bodies.Add((m[0], m[1], Surface.Count(m[2])));
	}

	public void Write(string output) {
		using var writer = new StreamWriter(output) { NewLine = "\n" };
		void Line(params string[] parts) => writer.WriteLine(string.Join('\t', parts));
		foreach (var (a, b) in namespaces.OrderBy(n => n.Key, StringComparer.Ordinal)) Line("N", a, b);
		foreach (var (a, b) in types) Line("T", a, b);
		foreach (var (a, b) in types) {
			if (!visible.Contains(b) || !java.TryGetValue(a, out var type)) continue;
			Line("V", a, "1");
			var theirs = published[b].Members.Where(m => m.Kind != "field").Select(m => m.Kind == "property" ? m.Name : $"{m.Name}/{m.Count}").ToHashSet();
			foreach (var m in type.Members.Where(m => m.Kind != "field").DistinctBy(m => (m.Name, m.Count))) {
				string to = renamed.GetValueOrDefault((a, $"{m.Name}/{m.Count}")) ?? renamed.GetValueOrDefault((a, m.Name), m.Name);
				if (theirs.Contains($"{to}/{m.Count}") || m.Count == 0 && properties.TryGetValue((a, m.Name), out string property) && theirs.Contains(property)) Line("V", a, $"{m.Name}/{m.Count}", "1");
			}
		}
		foreach (var r in rules['I']) Line("I", r[0], r[1], "1");
		foreach (var (type, member, count) in bodies) Line("D", type, $"{member}/{count}", "1");
		foreach (var (a, c) in acronyms.OrderBy(n => n.Key, StringComparer.Ordinal)) Line("A", a, c.Top);
		foreach (var ((type, member, parameters), shapes) in retyped) Line("R", type, member, parameters, string.Join(';', shapes));
		foreach (var ((type, member), to) in properties) Line("P", type, member, to);
		foreach (var ((type, member), to) in renamed) Line("M", type, member, to);
		Console.WriteLine($"{types.Count} types, {namespaces.Count} namespaces, {renamed.Count} members with another name, {properties.Count} properties, {retyped.Count} members with other types");
	}
}

// How much of the published surface the generated library has. The details list what differs.
static class Comparison {
	public static void Write(string published, string made, string details) {
		var theirs = Surface.Read(published); var ours = Surface.Read(made);
		var count = new SortedDictionary<string, int>(StringComparer.Ordinal);
		var exact = new Dictionary<string, (int same, int all)>();
		using var writer = new StreamWriter(details) { NewLine = "\n" };
		void Note(string what, params string[] parts) { count[what] = count.GetValueOrDefault(what) + 1; writer.WriteLine(what + "\t" + string.Join("\t", parts)); }
		foreach (var (name, type) in theirs) {
			if (!ours.TryGetValue(name, out var mine)) { Note("type missing", name); continue; }
			var bases = Bases(ours, name).ToHashSet();
			foreach (string b in Bases(theirs, name).Where(b => theirs.ContainsKey(b) && !bases.Contains(b))) Note("other base class", name, b);
			var have = mine.Members.ToHashSet();
			foreach (var m in type.Members) {
				var (same, all) = exact.GetValueOrDefault(m.Kind);
				bool found = have.Contains(m);
				exact[m.Kind] = (same + (found ? 1 : 0), all + 1);
				if (found) continue;
				var others = mine.Members.Where(x => x.Name == m.Name && x.Count == m.Count).ToList();
				string kind = have.Contains(m with { Const = !m.Const }) ? m.Const ? "no constant" : "constant" : others.Any(x => x.Kind == m.Kind && x.Parameters == m.Parameters) ? "other result" : m.Parameters.Contains("Span<") ? "span only" : others.Count > 0 ? "other parameter types" : "missing";
				Note($"{m.Kind}: {kind}", name, m.Name, m.Parameters, m.Result, string.Join("|", others.Select(o => o.Parameters + ":" + o.Result)));
			}
		}
		foreach (var (what, n) in count) Console.WriteLine($"{n,6} {what}");
		foreach (var (kind, (same, all)) in exact) Console.WriteLine($"{kind}: {same} of {all} the same, {100.0 * same / all:0.0} %");
	}

	static IEnumerable<string> Bases(OrderedDictionary<string, Surface.Type> types, string name) {
		while (types.TryGetValue(name, out var type) && type.Kind == "class" && type.Bases.Except(type.Interfaces).FirstOrDefault() is { } b) yield return name = b;
	}
}

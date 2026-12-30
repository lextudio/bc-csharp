using System.Text.RegularExpressions;

// Corrections of the text of converted files: "@ file", then lines "- old" and "+ new", an empty line between two corrections.
// The old text must be there; every occurrence of it is replaced.
static class Edits {
	public static void Apply(string edits, string folder) {
		string file = null; List<string> old = [], now = [];
		var missing = new List<string>();
		foreach (string line in File.ReadLines(edits).Append("")) {
			if (line.StartsWith("@ ")) { Flush(); file = $"{folder}/{line[2..]}"; }
			else if (line.StartsWith("- ")) { if (now.Count > 0) Flush(); old.Add(line[2..]); }
			else if (line.StartsWith('+')) now.Add(line.Length > 2 ? line[2..] : "");
			else if (line == "") Flush();
		}
		if (missing.Count > 0) throw new InvalidDataException($"{edits}: not found:\n" + string.Join("\n", missing));

		void Flush() {
			if (old.Count == 0) return;
			string text = File.ReadAllText(file), from = string.Join("\n", old);
			if (text.Contains(from)) File.WriteAllText(file, text.Replace(from, string.Join("\n", now))); else missing.Add($"{file}: {old[0].Trim()}");
			old.Clear(); now.Clear();
		}
	}

	// Constants that are fields in the C# library: a program compiled against a field does not find a constant.
	// Those that a "case" asks for stay constants.
	public static void Constants(string published, string folder) {
		var types = Surface.Read(published);
		int changed = 0;
		var texts = Directory.EnumerateFiles(folder, "*.cs", SearchOption.AllDirectories).ToDictionary(file => file, File.ReadAllText);
		var cases = texts.ToDictionary(t => t.Key, t => Regex.Matches(t.Value, @"\bcase ([\w.]+)[ :]").Select(m => string.Join('.', m.Groups[1].Value.Split('.').TakeLast(2))).ToHashSet());
		var elsewhere = cases.Values.SelectMany(c => c).Where(c => c.Contains('.')).ToHashSet();
		foreach (var (file, text) in texts) {
			if (!text.Contains(" const ")) continue;
			string space = Regex.Match(text, @"^namespace ([\w.]+);", RegexOptions.Multiline).Groups[1].Value;
			var outer = new List<string>();
			// The members of a type are one tab further in than the type.
			string now = Regex.Replace(text, @"^(\t*)(?:(?:(?:public|protected|internal|private|abstract|sealed|static|partial|new) )*(?:class|interface|struct) (\w+)|((?:public|protected|protected internal) (?:new )?)const (\S+ (\w+) = ))", m => {
				int depth = m.Groups[1].Length;
				if (m.Groups[2].Success) { outer.RemoveRange(Math.Min(depth, outer.Count), Math.Max(0, outer.Count - depth)); outer.Add(m.Groups[2].Value); return m.Value; }
				if (depth == 0 || outer.Count < depth || !types.TryGetValue($"{space}.{string.Join('+', outer.Take(depth))}", out var type)) return m.Value;
				if (!type.Members.Any(f => f.Kind == "field" && f.Name == m.Groups[5].Value && !f.Const)) return m.Value;
				if (cases[file].Contains(m.Groups[5].Value) || elsewhere.Contains($"{outer[depth - 1]}.{m.Groups[5].Value}")) return m.Value;
				changed++;
				return $"{m.Groups[1]}{m.Groups[3]}static readonly {m.Groups[4]}";
			}, RegexOptions.Multiline);
			if (now != text) File.WriteAllText(file, now);
		}
		Console.WriteLine($"Constants that are fields in the C# library: {changed}");
	}

	// Exceptions that keep their cause in a field, as in Java, tell .NET of it as well
	public static void Causes(string folder) {
		foreach (string file in Directory.EnumerateFiles(folder, "*.cs", SearchOption.AllDirectories)) {
			string text = File.ReadAllText(file);
			if (!text.Contains("HasCause")) continue;
			string now = Regex.Replace(text, @"(\(string (\w+), System\.Exception (\w+)\) : base\(\2)\)", "$1, $3)");
			if (now != text) File.WriteAllText(file, now);
		}
	}
}

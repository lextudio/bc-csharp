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

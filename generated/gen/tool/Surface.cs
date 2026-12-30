using System.Reflection;

// A list of the members of an assembly, one in a line: type, kind, name, parameter types, result, and "const" for a constant, with tabs between.
// The line of a type itself has the kind of type, the base class and the interfaces instead.
static class Surface {
	public sealed record Member(string Kind, string Name, string Parameters, string Result, bool Const = false) {
		public int Count => Surface.Count(Parameters);
	}

	public sealed class Type(string kind, string baseType, string interfaces) {
		public string Kind => kind;
		public readonly List<Member> Members = [];
		public readonly List<string> Bases = [.. new[] { baseType }.Concat(interfaces.Split(',')).Where(b => b != "")], Interfaces = [.. interfaces.Split(',').Where(b => b != "")];
	}

	public static int Count(string parameters) => parameters == "" ? 0 : parameters.Count(c => c == ',') + 1;

	public static void Write(string assembly, string output, bool all) {
		var files = Directory.GetFiles(Path.GetDirectoryName(typeof(object).Assembly.Location), "*.dll").Append(assembly);
		using var context = new MetadataLoadContext(new PathAssemblyResolver(files));
		using var writer = new StreamWriter(output) { NewLine = "\n" };
		const BindingFlags every = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;
		bool Seen(MethodBase m) => m != null && (all || m.IsPublic || m.IsFamily || m.IsFamilyOrAssembly);
		foreach (var t in context.LoadFromAssemblyPath(Path.GetFullPath(assembly)).GetTypes().Where(t => t.IsVisible || all && !t.Name.Contains('<') && !t.Name.Contains('_')).OrderBy(t => t.FullName, StringComparer.Ordinal)) {
			string kind = t.IsInterface ? "interface" : t.IsEnum ? "enum" : t.IsValueType ? "struct" : t.BaseType?.FullName == "System.MulticastDelegate" ? "delegate" : "class";
			writer.WriteLine($"{t.FullName}\ttype\t{kind}\t{(t.BaseType == null ? "" : Name(t.BaseType))}\t{string.Join(",", t.GetInterfaces().Select(Name))}");
			void Line(string what, string name, IEnumerable<ParameterInfo> parameters, System.Type result, bool constant = false) =>
				writer.WriteLine($"{t.FullName}\t{what}\t{name}\t{string.Join(",", parameters.Select(p => Name(p.ParameterType)))}\t{(result == null ? "" : Name(result))}{(constant ? "\tconst" : "")}");
			foreach (var m in t.GetConstructors(every).Where(Seen)) Line("ctor", ".ctor", m.GetParameters(), null);
			foreach (var m in t.GetMethods(every).Where(m => Seen(m) && !m.IsSpecialName)) Line("method", m.Name, m.GetParameters(), m.ReturnType);
			foreach (var p in t.GetProperties(every).Where(p => Seen(p.GetMethod) || Seen(p.SetMethod))) Line("property", p.Name, p.GetIndexParameters(), p.PropertyType);
			foreach (var f in t.GetFields(every).Where(f => all || f.IsPublic || f.IsFamily || f.IsFamilyOrAssembly)) Line("field", f.Name, [], f.FieldType, f.IsLiteral && !t.IsEnum);
		}
	}

	static string Name(System.Type t) => t.IsArray ? Name(t.GetElementType()) + "[]" : t.IsByRef ? "ref " + Name(t.GetElementType()) :
		t.IsGenericType ? (t.FullName ?? t.Name).Split('`')[0] + "<" + string.Join(",", t.GetGenericArguments().Select(Name)) + ">" : t.FullName ?? t.Name;

	public static OrderedDictionary<string, Type> Read(string file) {
		var types = new OrderedDictionary<string, Type>();
		foreach (string line in File.ReadLines(file)) {
			string[] p = line.Split('\t');
			string At(int i) => i < p.Length ? p[i] : "";
			if (p[1] == "type") types[p[0]] = new(p[2], At(3), At(4));
			else if (types.TryGetValue(p[0], out var type)) type.Members.Add(new(p[1], p[2], At(3), At(4), At(5) == "const"));
		}
		return types;
	}
}

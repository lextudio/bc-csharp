using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

// The large tables of numbers that the Java library reads from files become arrays in the source, as the C# library has them:
// what an application does not use can then be left out of it. The files give each table four times its size, the rest being zeros,
// of which one stays: the last row of a table may end with it.
static class Tables {
	/// <summary>"x = LowmcConstants.ReadArray(input);" in the class LowmcConstantsL1 takes the next table of lowmcL1.bin.properties.</summary>
	public static void Write(string resources, string folder) {
		foreach (string resource in Directory.GetFiles(resources, "*.bin.properties").Order(StringComparer.Ordinal)) {
			string file = Directory.GetFiles(folder, $"LowmcConstants{Path.GetFileName(resource).Split('.')[0]["lowmc".Length..]}.cs").Single();
			using var packed = new GZipStream(File.OpenRead(resource), CompressionMode.Decompress);
			var arrays = new StringBuilder();
			string text = Regex.Replace(File.ReadAllText(file), @"\b(\w+) = \w+\.ReadArray\(input\);", m => {
				int[] values = new int[Next(packed)];
				for (int i = 0; i < values.Length; i++) values[i] = Next(packed);
				arrays.Append($"\n\tprivate static readonly int[] {m.Groups[1].Value}_ = new int[] {{\n");
				foreach (var line in values.Take(values.AsSpan().TrimEnd(0).Length + 1).Chunk(8)) arrays.Append("\t\t").AppendJoin(", ", line).Append(",\n");
				arrays.Append("\t};\n");
				return $"{m.Groups[1].Value} = {m.Groups[1].Value}_;";
			});
			text = Regex.Replace(text, @"\t\t// load a properties file\n\t\ttry \{\n.*?new DataInputStream.*?\n(.*?)\t\t\}\n\t\tcatch .*?\n\t\t\}\n", m => m.Groups[1].Value.Replace("\t\t\t", "\t\t"), RegexOptions.Singleline);
			if (arrays.Length == 0 || packed.ReadByte() >= 0) throw new InvalidDataException($"{file} does not read {resource} as expected.");
			File.WriteAllText(file, text.TrimEnd()[..^1] + arrays + "}\n");
		}
	}

	static int Next(Stream stream) {
		Span<byte> bytes = stackalloc byte[4];
		stream.ReadExactly(bytes);
		return BinaryPrimitives.ReadInt32BigEndian(bytes);
	}
}

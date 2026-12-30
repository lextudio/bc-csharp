// The steps of convert.ps1 that are not the conversion itself.
switch (args) {
	case ["surface", var assembly, var output, ..]: Surface.Write(assembly, output, args is [.., "all"]); break;
	case ["names", var java, var members, var published, var every, var rules, var output]: new Names(java, members, published, every, rules).Write(output); break;
	case ["edit", var edits, var folder]: Edits.Apply(edits, folder); break;
	case ["causes", var folder]: Edits.Causes(folder); break;
	case ["constants", var published, var folder]: Edits.Constants(published, folder); break;
	case ["tables", var resources, var folder]: Tables.Write(resources, folder); break;
	case ["compare", var published, var made, var details]: Comparison.Write(published, made, details); break;
	default: throw new ArgumentException("unknown step: " + string.Join(' ', args));
}

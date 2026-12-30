using System;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using Org.BouncyCastle.Utilities.Test;

// Runs the converted tests, all of them or those whose names have one of the words given.
static class Program {
	static int Main(string[] words) {
		int passed = 0, failed = 0;
		foreach (var type in typeof(ITest).Assembly.GetTypes().Where(t => typeof(ITest).IsAssignableFrom(t) && !t.IsAbstract && t.GetConstructor(Type.EmptyTypes) != null && (words.Length == 0 || words.Any(t.Name.Contains))).OrderBy(t => t.FullName, StringComparer.Ordinal)) {
			var watch = Stopwatch.StartNew();
			string problem = null;
			// Some tests go deep
			var thread = new Thread(() => {
				try {
					var result = ((ITest)Activator.CreateInstance(type)).Perform();
					problem = result.IsSuccessful() ? "" : $"{result} {result.GetException()}";
				} catch (Exception e) {
					problem = e.ToString();
				}
			}, 64 << 20) { IsBackground = true };
			thread.Start();
			if (!thread.Join(TimeSpan.FromMinutes(2))) problem = "no end after two minutes";
			if (problem == "") passed++; else failed++;
			Console.WriteLine($"{(problem == "" ? "ok  " : "FAIL")} {type.FullName} {watch.ElapsedMilliseconds} ms {string.Join(" | ", problem.Split('\n').Take(words.Length > 0 ? 25 : 7)).Trim()}");
		}
		Console.WriteLine($"{passed} passed, {failed} failed");
		return failed;
	}
}

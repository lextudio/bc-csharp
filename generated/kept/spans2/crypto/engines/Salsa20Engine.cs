using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Engines {
partial class Salsa20Engine {
	public virtual void ProcessBytes(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		ProcessBytes(input_, 0, input.Length, output_, 0);
		output_.CopyTo(output);
	}
}
}

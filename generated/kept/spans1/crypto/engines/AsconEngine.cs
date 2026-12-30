using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Engines {
partial class AsconEngine {
	private void ProcessFinalDecrypt(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		ProcessFinalDecrypt(input_, 0, output_, 0);
		output_.CopyTo(output);
	}
	private void ProcessFinalEncrypt(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		ProcessFinalEncrypt(input_, 0, output_, 0);
		output_.CopyTo(output);
	}
}
}

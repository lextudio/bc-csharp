using System;
using System.Diagnostics;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Engines {
partial class AesLightEngine {
	public int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		var result_ = ProcessBlock(input_, 0, output_, 0);
		output_.CopyTo(output);
		return result_;
	}
}
}

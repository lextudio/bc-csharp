using System;
using Org.BouncyCastle.Crypto.Modes;
namespace Org.BouncyCastle.Crypto {
partial class StreamBlockCipher {
	public virtual void ProcessBytes(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		ProcessBytes(input_, 0, input.Length, output_, 0);
		output_.CopyTo(output);
	}
}
}

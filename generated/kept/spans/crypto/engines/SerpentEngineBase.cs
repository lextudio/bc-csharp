using System;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Engines {
partial class SerpentEngineBase {
	internal virtual void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		EncryptBlock(input_, 0, output_, 0);
		output_.CopyTo(output);
	}
	internal virtual void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		DecryptBlock(input_, 0, output_, 0);
		output_.CopyTo(output);
	}
}
}

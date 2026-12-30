using System;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Engines {
partial class BlowfishEngine {
	private void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		EncryptBlock(input_, 0, output_, 0);
		output_.CopyTo(output);
	}
	private void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		DecryptBlock(input_, 0, output_, 0);
		output_.CopyTo(output);
	}
}
}

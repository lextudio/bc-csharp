using System;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Engines {
partial class Cast5Engine {
	internal virtual int EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		var result_ = EncryptBlock(input_, 0, output_, 0);
		output_.CopyTo(output);
		return result_;
	}
	internal virtual int DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		var result_ = DecryptBlock(input_, 0, output_, 0);
		output_.CopyTo(output);
		return result_;
	}
}
}

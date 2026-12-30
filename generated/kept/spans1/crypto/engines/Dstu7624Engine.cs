using System;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
namespace Org.BouncyCastle.Crypto.Engines {
partial class Dstu7624Engine {
	public virtual int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		var result_ = ProcessBlock(input_, 0, output_, 0);
		output_.CopyTo(output);
		return result_;
	}
	private void DecryptBlock_128(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		DecryptBlock_128(input_, 0, output_, 0);
		output_.CopyTo(output);
	}
	private void EncryptBlock_128(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		EncryptBlock_128(input_, 0, output_, 0);
		output_.CopyTo(output);
	}
}
}

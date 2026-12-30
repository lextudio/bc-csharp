using System;
namespace Org.BouncyCastle.Crypto {
partial interface IDigest {
	void BlockUpdate(ReadOnlySpan<byte> input) {
		var input_ = input.ToArray();
		BlockUpdate(input_, 0, input.Length);
	}
	int DoFinal(Span<byte> output) {
		var output_ = output.ToArray();
		var result_ = DoFinal(output_, 0);
		output_.CopyTo(output);
		return result_;
	}
}
}

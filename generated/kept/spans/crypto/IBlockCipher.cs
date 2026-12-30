using System;
namespace Org.BouncyCastle.Crypto {
partial interface IBlockCipher {
	int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		var result_ = ProcessBlock(input_, 0, output_, 0);
		output_.CopyTo(output);
		return result_;
	}
}
}

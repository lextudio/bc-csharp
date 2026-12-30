using System;
namespace Org.BouncyCastle.Crypto {
partial interface ISigner {
	void BlockUpdate(ReadOnlySpan<byte> input) {
		var input_ = input.ToArray();
		BlockUpdate(input_, 0, input.Length);
	}
}
}

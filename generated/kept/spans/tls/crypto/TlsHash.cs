using System;
namespace Org.BouncyCastle.Tls.Crypto {
partial interface ITlsHash {
	void Update(ReadOnlySpan<byte> input) {
		var input_ = input.ToArray();
		Update(input_, 0, input.Length);
	}
}
}

using System;
namespace Org.BouncyCastle.Tls.Crypto {
partial interface ITlsMac {
	void SetKey(ReadOnlySpan<byte> key) {
		var key_ = key.ToArray();
		SetKey(key_, 0, key.Length);
	}
	void Update(ReadOnlySpan<byte> input) {
		var input_ = input.ToArray();
		Update(input_, 0, input.Length);
	}
}
}

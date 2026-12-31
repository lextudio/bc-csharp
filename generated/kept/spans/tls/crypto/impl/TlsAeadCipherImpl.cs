using System;
using System.IO;
namespace Org.BouncyCastle.Tls.Crypto.Impl {
partial interface ITlsAeadCipherImpl {
	void SetKey(ReadOnlySpan<byte> key) {
		var key_ = key.ToArray();
		SetKey(key_, 0, key.Length);
	}
}
}

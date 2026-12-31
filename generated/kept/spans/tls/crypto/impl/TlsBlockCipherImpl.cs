using System;
using System.IO;
namespace Org.BouncyCastle.Tls.Crypto.Impl {
partial interface ITlsBlockCipherImpl {
	void SetKey(ReadOnlySpan<byte> key) {
		var key_ = key.ToArray();
		SetKey(key_, 0, key.Length);
	}
	void Init(ReadOnlySpan<byte> iv) {
		var iv_ = iv.ToArray();
		Init(iv_, 0, iv.Length);
	}
}
}

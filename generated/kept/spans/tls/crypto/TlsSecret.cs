using System;
using System.IO;
namespace Org.BouncyCastle.Tls.Crypto {
partial interface ITlsSecret {
	ITlsSecret HkdfExpand(int cryptoHashAlgorithm, ReadOnlySpan<byte> info, int length) {
		var info_ = info.ToArray();
		var result_ = HkdfExpand(cryptoHashAlgorithm, info_, length);
		return result_;
	}
}
}

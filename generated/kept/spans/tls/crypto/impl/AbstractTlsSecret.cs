using System;
using System.IO;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Tls.Crypto.Impl {
partial class AbstractTlsSecret {
	public virtual ITlsSecret HkdfExpand(int cryptoHashAlgorithm, ReadOnlySpan<byte> info, int length) {
		var info_ = info.ToArray();
		var result_ = HkdfExpand(cryptoHashAlgorithm, info_, length);
		return result_;
	}
}
}

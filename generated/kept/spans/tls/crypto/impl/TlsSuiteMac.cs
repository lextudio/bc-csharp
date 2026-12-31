using System;
namespace Org.BouncyCastle.Tls.Crypto.Impl {
partial interface ITlsSuiteMac {
	byte[] CalculateMac(long seqNo, short type, ReadOnlySpan<byte> message) {
		var message_ = message.ToArray();
		var result_ = CalculateMac(seqNo, type, message_, 0, message.Length);
		return result_;
	}
}
}

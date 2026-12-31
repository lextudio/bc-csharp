using System;
using System.IO;
namespace Org.BouncyCastle.Tls.Crypto {
partial interface ITlsCipher {
	TlsEncodeResult EncodePlaintext(long seqNo, short contentType, ProtocolVersion recordVersion, int headerAllocation, ReadOnlySpan<byte> plaintext) {
		var plaintext_ = plaintext.ToArray();
		var result_ = EncodePlaintext(seqNo, contentType, recordVersion, headerAllocation, plaintext_, 0, plaintext.Length);
		return result_;
	}
}
}

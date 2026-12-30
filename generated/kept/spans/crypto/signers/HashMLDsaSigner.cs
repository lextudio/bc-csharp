using System;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers.MLDsa;
using Org.BouncyCastle.Security;
namespace Org.BouncyCastle.Crypto.Signers {
partial class HashMLDsaSigner {
	public void BlockUpdate(ReadOnlySpan<byte> input) {
		var input_ = input.ToArray();
		BlockUpdate(input_, 0, input.Length);
	}
}
}

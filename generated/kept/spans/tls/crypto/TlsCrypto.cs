using System;
using System.Collections.Generic;
using System.IO;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
namespace Org.BouncyCastle.Tls.Crypto {
partial interface TlsCrypto {
	TlsNonceGenerator CreateNonceGenerator(ReadOnlySpan<byte> additionalSeedMaterial) {
		var additionalSeedMaterial_ = additionalSeedMaterial.ToArray();
		var result_ = CreateNonceGenerator(additionalSeedMaterial_);
		return result_;
	}
}
}

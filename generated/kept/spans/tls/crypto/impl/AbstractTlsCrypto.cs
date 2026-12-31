using System;
using System.Collections.Generic;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
namespace Org.BouncyCastle.Tls.Crypto.Impl {
partial class AbstractTlsCrypto {
	public virtual ITlsNonceGenerator CreateNonceGenerator(ReadOnlySpan<byte> additionalSeedMaterial) {
		var additionalSeedMaterial_ = additionalSeedMaterial.ToArray();
		var result_ = CreateNonceGenerator(additionalSeedMaterial_);
		return result_;
	}
}
}

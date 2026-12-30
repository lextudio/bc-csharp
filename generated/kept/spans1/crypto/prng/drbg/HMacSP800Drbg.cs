using System;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Prng.Drbg {
partial class HMacSP800Drbg {
	public void Reseed(ReadOnlySpan<byte> additionalInput) {
		var additionalInput_ = additionalInput.ToArray();
		Reseed(additionalInput_);
	}
}
}

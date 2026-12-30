using System;
namespace Org.BouncyCastle.Crypto.Prng.Drbg {
partial interface ISP80090Drbg {
	void Reseed(ReadOnlySpan<byte> additionalInput) {
		var additionalInput_ = additionalInput.ToArray();
		Reseed(additionalInput_);
	}
}
}

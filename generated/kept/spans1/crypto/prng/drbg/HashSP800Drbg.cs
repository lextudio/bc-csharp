using System;
using System.Collections.Generic;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Prng.Drbg {
partial class HashSP800Drbg {
	public void Reseed(ReadOnlySpan<byte> additionalInput) {
		var additionalInput_ = additionalInput.ToArray();
		Reseed(additionalInput_);
	}
}
}

using System;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;
namespace Org.BouncyCastle.Crypto.Prng.Drbg {
partial class CtrSP800Drbg {
	private void CTR_DRBG_Reseed_algorithm(ReadOnlySpan<byte> additionalInput) {
		var additionalInput_ = additionalInput.ToArray();
		CTR_DRBG_Reseed_algorithm(additionalInput_);
	}
}
}

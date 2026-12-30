using System;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;
namespace Org.BouncyCastle.Crypto.Prng.Drbg {
partial class CtrSP800Drbg {
	private void CTR_DRBG_Update(ReadOnlySpan<byte> seed, Span<byte> key, Span<byte> v) {
		var seed_ = seed.ToArray();
		var key_ = key.ToArray();
		var v_ = v.ToArray();
		CTR_DRBG_Update(seed_, key_, v_);
		key_.CopyTo(key);
		v_.CopyTo(v);
	}
	private void CTR_DRBG_Reseed_algorithm(ReadOnlySpan<byte> additionalInput) {
		var additionalInput_ = additionalInput.ToArray();
		CTR_DRBG_Reseed_algorithm(additionalInput_);
	}
}
}

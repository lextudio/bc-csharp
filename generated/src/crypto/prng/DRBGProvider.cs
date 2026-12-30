namespace Org.BouncyCastle.Crypto.Prng;

using Org.BouncyCastle.Sharpen;
using IEntropySource = Org.BouncyCastle.Crypto.IEntropySource;
using ISP80090Drbg = Org.BouncyCastle.Crypto.Prng.Drbg.ISP80090Drbg;

internal partial interface IDrbgProvider {
	string GetAlgorithm() {
		throw new System.NotSupportedException();
	}

	ISP80090Drbg Get(IEntropySource entropySource);
}

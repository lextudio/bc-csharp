namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using IRandomGenerator = Org.BouncyCastle.Crypto.Prng.IRandomGenerator;
using ITlsNonceGenerator = Org.BouncyCastle.Tls.Crypto.ITlsNonceGenerator;

internal sealed partial class BcTlsNonceGenerator : ITlsNonceGenerator {
	private readonly IRandomGenerator m_randomGenerator;

	internal BcTlsNonceGenerator(IRandomGenerator randomGenerator) {
		this.m_randomGenerator = randomGenerator;
	}

	public byte[] GenerateNonce(int size) {
		byte[] nonce = new byte[size];
		m_randomGenerator.NextBytes(nonce);
		return nonce;
	}
}

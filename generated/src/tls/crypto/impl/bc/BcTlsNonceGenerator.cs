namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using IRandomGenerator = Org.BouncyCastle.Crypto.Prng.IRandomGenerator;
using TlsNonceGenerator = Org.BouncyCastle.Tls.Crypto.TlsNonceGenerator;

internal sealed partial class BcTlsNonceGenerator : TlsNonceGenerator {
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

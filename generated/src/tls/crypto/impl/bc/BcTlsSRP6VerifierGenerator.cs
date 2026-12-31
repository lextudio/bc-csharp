namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Srp6VerifierGenerator = Org.BouncyCastle.Crypto.Agreement.Srp.Srp6VerifierGenerator;
using ITlsSrp6VerifierGenerator = Org.BouncyCastle.Tls.Crypto.ITlsSrp6VerifierGenerator;

internal sealed partial class BcTlsSrp6VerifierGenerator : ITlsSrp6VerifierGenerator {
	private readonly Srp6VerifierGenerator m_srp6VerifierGenerator;

	internal BcTlsSrp6VerifierGenerator(Srp6VerifierGenerator srp6VerifierGenerator) {
		this.m_srp6VerifierGenerator = srp6VerifierGenerator;
	}

	public BigInteger GenerateVerifier(byte[] salt, byte[] identity, byte[] password) {
		return m_srp6VerifierGenerator.GenerateVerifier(salt, identity, password);
	}
}

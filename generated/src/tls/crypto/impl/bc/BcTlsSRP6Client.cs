namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using Srp6Client = Org.BouncyCastle.Crypto.Agreement.Srp.Srp6Client;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;
using ITlsSrp6Client = Org.BouncyCastle.Tls.Crypto.ITlsSrp6Client;

internal sealed partial class BcTlsSrp6Client : ITlsSrp6Client {
	private readonly Srp6Client m_srp6Client;

	internal BcTlsSrp6Client(Srp6Client srpClient) {
		this.m_srp6Client = srpClient;
	}

	public BigInteger CalculateSecret(BigInteger serverB) {
		try {
			return m_srp6Client.CalculateSecret(serverB);
		}
		catch (CryptoException e) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter, e);
		}
	}

	public BigInteger GenerateClientCredentials(byte[] srpSalt, byte[] identity, byte[] password) {
		return m_srp6Client.GenerateClientCredentials(srpSalt, identity, password);
	}
}

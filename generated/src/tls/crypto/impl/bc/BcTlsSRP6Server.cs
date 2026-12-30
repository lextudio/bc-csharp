namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using Srp6Server = Org.BouncyCastle.Crypto.Agreement.Srp.Srp6Server;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;
using TlsSrp6Server = Org.BouncyCastle.Tls.Crypto.TlsSrp6Server;

internal sealed partial class BcTlsSrp6Server : TlsSrp6Server {
	private readonly Srp6Server m_srp6Server;

	internal BcTlsSrp6Server(Srp6Server srp6Server) {
		this.m_srp6Server = srp6Server;
	}

	public BigInteger GenerateServerCredentials() {
		return m_srp6Server.GenerateServerCredentials();
	}

	public BigInteger CalculateSecret(BigInteger clientA) {
		try {
			return m_srp6Server.CalculateSecret(clientA);
		}
		catch (CryptoException e) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter, e);
		}
	}
}

namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ITlsAgreement = Org.BouncyCastle.Tls.Crypto.ITlsAgreement;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;
using X448 = Org.BouncyCastle.Math.EC.Rfc7748.X448;

/// <summary>Support class for X448 using the BC light-weight library.</summary>
public partial class BcX448 : ITlsAgreement {
	protected readonly BcTlsCrypto m_crypto;

	protected readonly byte[] m_privateKey = new byte[X448.ScalarSize];

	protected readonly byte[] m_peerPublicKey = new byte[X448.PointSize];

	public BcX448(BcTlsCrypto crypto) {
		this.m_crypto = crypto;
	}

	public virtual byte[] GenerateEphemeral() {
		X448.GeneratePrivateKey(m_crypto.SecureRandom, m_privateKey);
		byte[] publicKey = new byte[X448.PointSize];
		X448.GeneratePublicKey(m_privateKey, 0, publicKey, 0);
		return publicKey;
	}

	public virtual void ReceivePeerValue(byte[] peerValue) {
		if (peerValue == null || peerValue.Length != X448.PointSize) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		JavaSystem.Arraycopy(peerValue, 0, m_peerPublicKey, 0, X448.PointSize);
	}

	public virtual ITlsSecret CalculateSecret() {
		try {
			byte[] secret = new byte[X448.PointSize];
			if (!X448.CalculateAgreement(m_privateKey, 0, m_peerPublicKey, 0, secret, 0)) {
				throw new TlsFatalAlert(AlertDescription.handshake_failure);
			}
			return m_crypto.AdoptLocalSecret(secret);
		}
		finally {
			Arrays.Fill(m_privateKey, unchecked((byte)(0)));
			Arrays.Fill(m_peerPublicKey, unchecked((byte)(0)));
		}
	}
}

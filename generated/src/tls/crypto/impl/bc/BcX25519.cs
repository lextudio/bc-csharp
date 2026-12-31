namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ITlsAgreement = Org.BouncyCastle.Tls.Crypto.ITlsAgreement;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;
using X25519 = Org.BouncyCastle.Math.EC.Rfc7748.X25519;

/// <summary>Support class for X25519 using the BC light-weight library.</summary>
public partial class BcX25519 : ITlsAgreement {
	protected readonly BcTlsCrypto m_crypto;

	protected readonly byte[] m_privateKey = new byte[X25519.ScalarSize];

	protected readonly byte[] m_peerPublicKey = new byte[X25519.PointSize];

	public BcX25519(BcTlsCrypto crypto) {
		this.m_crypto = crypto;
	}

	public virtual byte[] GenerateEphemeral() {
		X25519.GeneratePrivateKey(m_crypto.SecureRandom, m_privateKey);
		byte[] publicKey = new byte[X25519.PointSize];
		X25519.GeneratePublicKey(m_privateKey, 0, publicKey, 0);
		return publicKey;
	}

	public virtual void ReceivePeerValue(byte[] peerValue) {
		if (peerValue == null || peerValue.Length != X25519.PointSize) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		JavaSystem.Arraycopy(peerValue, 0, m_peerPublicKey, 0, X25519.PointSize);
	}

	public virtual ITlsSecret CalculateSecret() {
		try {
			byte[] secret = new byte[X25519.PointSize];
			if (!X25519.CalculateAgreement(m_privateKey, 0, m_peerPublicKey, 0, secret, 0)) {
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

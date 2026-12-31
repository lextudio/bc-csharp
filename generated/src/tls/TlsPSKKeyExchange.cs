namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ITlsAgreement = Org.BouncyCastle.Tls.Crypto.ITlsAgreement;
using TlsCertificateRole = Org.BouncyCastle.Tls.Crypto.TlsCertificateRole;
using TlsCryptoParameters = Org.BouncyCastle.Tls.Crypto.TlsCryptoParameters;
using TlsDHConfig = Org.BouncyCastle.Tls.Crypto.TlsDHConfig;
using TlsECConfig = Org.BouncyCastle.Tls.Crypto.TlsECConfig;
using ITlsEncryptor = Org.BouncyCastle.Tls.Crypto.ITlsEncryptor;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

/// <summary>(D)TLS PSK key exchange (RFC 4279).</summary>
public partial class TlsPskKeyExchange : AbstractTlsKeyExchange {
	private static int CheckKeyExchange(int keyExchange) {
		switch (keyExchange) {
		case KeyExchangeAlgorithm.DhePsk:
		case KeyExchangeAlgorithm.EcdhePsk:
		case KeyExchangeAlgorithm.Psk:
		case KeyExchangeAlgorithm.RsaPsk:
			return keyExchange;
		default:
			throw new System.ArgumentException("unsupported key exchange algorithm");
		}
	}

	protected ITlsPskIdentity m_pskIdentity;

	protected ITlsPskIdentityManager m_pskIdentityManager;

	protected ITlsDHGroupVerifier m_dhGroupVerifier;

	protected byte[] m_psk_identity_hint = null;

	protected byte[] m_psk = null;

	protected TlsDHConfig m_dhConfig;

	protected TlsECConfig m_ecConfig;

	protected ITlsAgreement m_agreement;

	protected ITlsCredentialedDecryptor m_serverCredentials = null;

	protected ITlsEncryptor m_serverEncryptor;

	protected ITlsSecret m_preMasterSecret;

	public TlsPskKeyExchange(int keyExchange, ITlsPskIdentity pskIdentity, ITlsDHGroupVerifier dhGroupVerifier) : this(keyExchange, pskIdentity, null, dhGroupVerifier, null, null) {
	}

	public TlsPskKeyExchange(int keyExchange, ITlsPskIdentityManager pskIdentityManager, TlsDHConfig dhConfig, TlsECConfig ecConfig) : this(keyExchange, null, pskIdentityManager, null, dhConfig, ecConfig) {
	}

	private TlsPskKeyExchange(int keyExchange, ITlsPskIdentity pskIdentity, ITlsPskIdentityManager pskIdentityManager, ITlsDHGroupVerifier dhGroupVerifier, TlsDHConfig dhConfig, TlsECConfig ecConfig) : base(CheckKeyExchange(keyExchange)) {
		this.m_pskIdentity = pskIdentity;
		this.m_pskIdentityManager = pskIdentityManager;
		this.m_dhGroupVerifier = dhGroupVerifier;
		this.m_dhConfig = dhConfig;
		this.m_ecConfig = ecConfig;
	}

	public override void SkipServerCredentials() {
		if (m_keyExchange == KeyExchangeAlgorithm.RsaPsk) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	public override void ProcessServerCredentials(ITlsCredentials serverCredentials) {
		if (m_keyExchange != KeyExchangeAlgorithm.RsaPsk) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		this.m_serverCredentials = TlsUtilities.RequireDecryptorCredentials(serverCredentials);
	}

	public override void ProcessServerCertificate(Certificate serverCertificate) {
		if (m_keyExchange != KeyExchangeAlgorithm.RsaPsk) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		this.m_serverEncryptor = serverCertificate.GetCertificateAt(0).CreateEncryptor(TlsCertificateRole.RsaEncryption);
	}

	public override byte[] GenerateServerKeyExchange() {
		this.m_psk_identity_hint = m_pskIdentityManager.Hint;
		if (this.m_psk_identity_hint == null && !RequiresServerKeyExchange) {
			return null;
		}
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		if (this.m_psk_identity_hint == null) {
			TlsUtilities.WriteOpaque16(TlsUtilities.EmptyBytes, buf);
		}
		else {
			TlsUtilities.WriteOpaque16(this.m_psk_identity_hint, buf);
		}
		if (this.m_keyExchange == KeyExchangeAlgorithm.DhePsk) {
			if (this.m_dhConfig == null) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			TlsDHUtilities.WriteDHConfig(m_dhConfig, buf);
			this.m_agreement = m_context.Crypto.CreateDHDomain(m_dhConfig).CreateDH();
			GenerateEphemeralDH(buf);
		}
		else if (this.m_keyExchange == KeyExchangeAlgorithm.EcdhePsk) {
			if (this.m_ecConfig == null) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			TlsEccUtilities.WriteECConfig(m_ecConfig, buf);
			this.m_agreement = m_context.Crypto.CreateECDomain(m_ecConfig).CreateECDH();
			GenerateEphemeralECDH(buf);
		}
		return buf.ToByteArray();
	}

	public override bool RequiresServerKeyExchange {
		get {
			switch (m_keyExchange) {
			case KeyExchangeAlgorithm.DhePsk:
			case KeyExchangeAlgorithm.EcdhePsk:
				return true;
			default:
				return false;
			}
		}
	}

	public override void ProcessServerKeyExchange(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		this.m_psk_identity_hint = TlsUtilities.ReadOpaque16(input_);
		if (this.m_keyExchange == KeyExchangeAlgorithm.DhePsk) {
			this.m_dhConfig = TlsDHUtilities.ReceiveDHConfig(m_context, m_dhGroupVerifier, input_);
			byte[] y = TlsUtilities.ReadOpaque16(input_, 1);
			this.m_agreement = m_context.Crypto.CreateDHDomain(m_dhConfig).CreateDH();
			ProcessEphemeralDH(y);
		}
		else if (this.m_keyExchange == KeyExchangeAlgorithm.EcdhePsk) {
			this.m_ecConfig = TlsEccUtilities.ReceiveECDHConfig(m_context, input_);
			byte[] point = TlsUtilities.ReadOpaque8(input_, 1);
			this.m_agreement = m_context.Crypto.CreateECDomain(m_ecConfig).CreateECDH();
			ProcessEphemeralECDH(point);
		}
	}

	public override void ProcessClientCredentials(ITlsCredentials clientCredentials) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public override void GenerateClientKeyExchange(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		if (m_psk_identity_hint == null) {
			m_pskIdentity.SkipIdentityHint();
		}
		else {
			m_pskIdentity.NotifyIdentityHint(m_psk_identity_hint);
		}
		byte[] psk_identity = m_pskIdentity.PskIdentity;
		if (psk_identity == null) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		// a copy, as generatePreMasterSecret() clears it and the identity may have returned its own array
		this.m_psk = Arrays.Clone(m_pskIdentity.Psk);
		if (m_psk == null) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		TlsUtilities.WriteOpaque16(psk_identity, output_);
		m_context.SecurityParametersHandshake.pskIdentity = Arrays.Clone(psk_identity);
		if (this.m_keyExchange == KeyExchangeAlgorithm.DhePsk) {
			GenerateEphemeralDH(output_);
		}
		else if (this.m_keyExchange == KeyExchangeAlgorithm.EcdhePsk) {
			GenerateEphemeralECDH(output_);
		}
		else if (this.m_keyExchange == KeyExchangeAlgorithm.RsaPsk) {
			this.m_preMasterSecret = TlsUtilities.GenerateEncryptedPreMasterSecret(m_context, m_serverEncryptor, output_);
		}
	}

	public override void ProcessClientKeyExchange(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		byte[] psk_identity = TlsUtilities.ReadOpaque16(input_);
		// a copy, as generatePreMasterSecret() clears it and the manager may have returned its own array
		this.m_psk = Arrays.Clone(m_pskIdentityManager.GetPsk(psk_identity));
		if (m_psk == null) {
			throw new TlsFatalAlert(AlertDescription.unknown_psk_identity);
		}
		m_context.SecurityParametersHandshake.pskIdentity = psk_identity;
		if (this.m_keyExchange == KeyExchangeAlgorithm.DhePsk) {
			byte[] y = TlsUtilities.ReadOpaque16(input_, 1);
			ProcessEphemeralDH(y);
		}
		else if (this.m_keyExchange == KeyExchangeAlgorithm.EcdhePsk) {
			byte[] point = TlsUtilities.ReadOpaque8(input_, 1);
			ProcessEphemeralECDH(point);
		}
		else if (this.m_keyExchange == KeyExchangeAlgorithm.RsaPsk) {
			byte[] encryptedPreMasterSecret = TlsUtilities.ReadEncryptedPMS(m_context, input_);
			this.m_preMasterSecret = m_serverCredentials.Decrypt(new TlsCryptoParameters(m_context), encryptedPreMasterSecret);
		}
	}

	public override ITlsSecret GeneratePreMasterSecret() {
		byte[] other_secret = GenerateOtherSecret(m_psk.Length);
		ByteArrayOutputStream buf = new ByteArrayOutputStream(4 + other_secret.Length + m_psk.Length);
		TlsUtilities.WriteOpaque16(other_secret, buf);
		TlsUtilities.WriteOpaque16(m_psk, buf);
		Arrays.Fill(m_psk, unchecked((byte)(0)));
		this.m_psk = null;
		return m_context.Crypto.CreateSecret(buf.ToByteArray());
	}

	protected virtual void GenerateEphemeralDH(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		byte[] y = m_agreement.GenerateEphemeral();
		TlsUtilities.WriteOpaque16(y, output_);
	}

	protected virtual void GenerateEphemeralECDH(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		byte[] point = m_agreement.GenerateEphemeral();
		TlsUtilities.WriteOpaque8(point, output_);
	}

	protected virtual byte[] GenerateOtherSecret(int pskLength) {
		if (this.m_keyExchange == KeyExchangeAlgorithm.Psk) {
			return new byte[pskLength];
		}
		if (this.m_keyExchange == KeyExchangeAlgorithm.DhePsk || this.m_keyExchange == KeyExchangeAlgorithm.EcdhePsk) {
			if (m_agreement != null) {
				return m_agreement.CalculateSecret().Extract();
			}
		}
		if (this.m_keyExchange == KeyExchangeAlgorithm.RsaPsk) {
			if (m_preMasterSecret != null) {
				return this.m_preMasterSecret.Extract();
			}
		}
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	protected virtual void ProcessEphemeralDH(byte[] y) {
		this.m_agreement.ReceivePeerValue(y);
	}

	protected virtual void ProcessEphemeralECDH(byte[] point) {
		TlsEccUtilities.CheckPointEncoding(m_ecConfig.NamedGroup, point);
		this.m_agreement.ReceivePeerValue(point);
	}
}

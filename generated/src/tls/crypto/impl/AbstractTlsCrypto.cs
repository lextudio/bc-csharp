namespace Org.BouncyCastle.Tls.Crypto.Impl;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CertificateType = Org.BouncyCastle.Tls.CertificateType;
using ProtocolVersion = Org.BouncyCastle.Tls.ProtocolVersion;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;
using ITlsCertificate = Org.BouncyCastle.Tls.Crypto.ITlsCertificate;
using ITlsCipher = Org.BouncyCastle.Tls.Crypto.ITlsCipher;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;
using TlsCryptoParameters = Org.BouncyCastle.Tls.Crypto.TlsCryptoParameters;
using TlsDHConfig = Org.BouncyCastle.Tls.Crypto.TlsDHConfig;
using ITlsDHDomain = Org.BouncyCastle.Tls.Crypto.ITlsDHDomain;
using TlsECConfig = Org.BouncyCastle.Tls.Crypto.TlsECConfig;
using ITlsECDomain = Org.BouncyCastle.Tls.Crypto.ITlsECDomain;
using ITlsHash = Org.BouncyCastle.Tls.Crypto.ITlsHash;
using ITlsHmac = Org.BouncyCastle.Tls.Crypto.ITlsHmac;
using TlsKemConfig = Org.BouncyCastle.Tls.Crypto.TlsKemConfig;
using ITlsKemDomain = Org.BouncyCastle.Tls.Crypto.ITlsKemDomain;
using ITlsNonceGenerator = Org.BouncyCastle.Tls.Crypto.ITlsNonceGenerator;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;
using ITlsSrp6Client = Org.BouncyCastle.Tls.Crypto.ITlsSrp6Client;
using ITlsSrp6Server = Org.BouncyCastle.Tls.Crypto.ITlsSrp6Server;
using ITlsSrp6VerifierGenerator = Org.BouncyCastle.Tls.Crypto.ITlsSrp6VerifierGenerator;
using TlsSrpConfig = Org.BouncyCastle.Tls.Crypto.TlsSrpConfig;

/// <summary>
/// Base class for a TlsCrypto implementation that provides some needed methods from elsewhere in the impl package.
/// </summary>
public abstract partial class AbstractTlsCrypto : ITlsCrypto {
	public virtual ITlsSecret AdoptSecret(ITlsSecret secret) {
		// TODO[tls] Need an alternative that doesn't require AbstractTlsSecret (which holds literal data)
		if (secret is AbstractTlsSecret) {
			AbstractTlsSecret sec = (AbstractTlsSecret)secret;
			return CreateSecret(sec.CopyData());
		}
		throw new System.ArgumentException("unrecognized TlsSecret - cannot copy data: " + secret.GetType().GetName());
	}

	public virtual bool HasCertificateType(short certificateType) {
		return CertificateType.IsValid(certificateType);
	}

	public abstract ITlsCertificate CreateCertificate(byte[] a0);

	public abstract ITlsCertificate CreateCertificate(short a0, byte[] a1);

	public abstract ITlsCipher CreateCipher(TlsCryptoParameters a0, int a1, int a2);

	public abstract ITlsDHDomain CreateDHDomain(TlsDHConfig a0);

	public abstract ITlsECDomain CreateECDomain(TlsECConfig a0);

	public abstract ITlsHmac CreateHmac(int a0);

	public abstract ITlsHmac CreateHmacForHash(int a0);

	public abstract ITlsHash CreateHash(int a0);

	public abstract ITlsSecret CreateHybridSecret(ITlsSecret a0, ITlsSecret a1);

	public abstract ITlsKemDomain CreateKemDomain(TlsKemConfig a0);

	public abstract ITlsNonceGenerator CreateNonceGenerator(byte[] a0);

	public abstract ITlsSrp6Client CreateSrp6Client(TlsSrpConfig a0);

	public abstract ITlsSrp6Server CreateSrp6Server(TlsSrpConfig a0, BigInteger a1);

	public abstract ITlsSrp6VerifierGenerator CreateSrp6VerifierGenerator(TlsSrpConfig a0);

	public abstract ITlsSecret CreateSecret(byte[] a0);

	public abstract ITlsSecret GenerateRsaPreMasterSecret(ProtocolVersion a0);

	public abstract global::Org.BouncyCastle.Security.SecureRandom SecureRandom { get; }

	public abstract bool HasAnyStreamVerifiers(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> a0);

	public abstract bool HasAnyStreamVerifiersLegacy(short[] a0);

	public abstract bool HasCryptoHashAlgorithm(int a0);

	public abstract bool HasCryptoSignatureAlgorithm(int a0);

	public abstract bool HasDHAgreement();

	public abstract bool HasECDHAgreement();

	public abstract bool HasEncryptionAlgorithm(int a0);

	public abstract bool HasHkdfAlgorithm(int a0);

	public abstract bool HasKemAgreement();

	public abstract bool HasMacAlgorithm(int a0);

	public abstract bool HasNamedGroup(int a0);

	public abstract bool HasRsaEncryption();

	public abstract bool HasSrpAuthentication();

	public abstract bool HasSignatureAlgorithm(short a0);

	public abstract bool HasSignatureAndHashAlgorithm(SignatureAndHashAlgorithm a0);

	public abstract bool HasSignatureScheme(int a0);

	public abstract ITlsSecret HkdfInit(int a0);
}

namespace Org.BouncyCastle.Tls.Crypto.Impl;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CertificateType = Org.BouncyCastle.Tls.CertificateType;
using ProtocolVersion = Org.BouncyCastle.Tls.ProtocolVersion;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;
using TlsCertificate = Org.BouncyCastle.Tls.Crypto.TlsCertificate;
using TlsCipher = Org.BouncyCastle.Tls.Crypto.TlsCipher;
using TlsCrypto = Org.BouncyCastle.Tls.Crypto.TlsCrypto;
using TlsCryptoParameters = Org.BouncyCastle.Tls.Crypto.TlsCryptoParameters;
using TlsDHConfig = Org.BouncyCastle.Tls.Crypto.TlsDHConfig;
using TlsDHDomain = Org.BouncyCastle.Tls.Crypto.TlsDHDomain;
using TlsECConfig = Org.BouncyCastle.Tls.Crypto.TlsECConfig;
using TlsECDomain = Org.BouncyCastle.Tls.Crypto.TlsECDomain;
using TlsHash = Org.BouncyCastle.Tls.Crypto.TlsHash;
using TlsHmac = Org.BouncyCastle.Tls.Crypto.TlsHmac;
using TlsKemConfig = Org.BouncyCastle.Tls.Crypto.TlsKemConfig;
using TlsKemDomain = Org.BouncyCastle.Tls.Crypto.TlsKemDomain;
using TlsNonceGenerator = Org.BouncyCastle.Tls.Crypto.TlsNonceGenerator;
using TlsSecret = Org.BouncyCastle.Tls.Crypto.TlsSecret;
using TlsSrp6Client = Org.BouncyCastle.Tls.Crypto.TlsSrp6Client;
using TlsSrp6Server = Org.BouncyCastle.Tls.Crypto.TlsSrp6Server;
using TlsSrp6VerifierGenerator = Org.BouncyCastle.Tls.Crypto.TlsSrp6VerifierGenerator;
using TlsSrpConfig = Org.BouncyCastle.Tls.Crypto.TlsSrpConfig;

/*
 * Base class for a TlsCrypto implementation that provides some needed methods from elsewhere in the impl package.
 */
public abstract partial class AbstractTlsCrypto : TlsCrypto {
	public virtual TlsSecret AdoptSecret(TlsSecret secret) {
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

	public abstract TlsCertificate CreateCertificate(byte[] a0);

	public abstract TlsCertificate CreateCertificate(short a0, byte[] a1);

	public abstract TlsCipher CreateCipher(TlsCryptoParameters a0, int a1, int a2);

	public abstract TlsDHDomain CreateDHDomain(TlsDHConfig a0);

	public abstract TlsECDomain CreateECDomain(TlsECConfig a0);

	public abstract TlsHmac CreateHmac(int a0);

	public abstract TlsHmac CreateHmacForHash(int a0);

	public abstract TlsHash CreateHash(int a0);

	public abstract TlsSecret CreateHybridSecret(TlsSecret a0, TlsSecret a1);

	public abstract TlsKemDomain CreateKemDomain(TlsKemConfig a0);

	public abstract TlsNonceGenerator CreateNonceGenerator(byte[] a0);

	public abstract TlsSrp6Client CreateSrp6Client(TlsSrpConfig a0);

	public abstract TlsSrp6Server CreateSrp6Server(TlsSrpConfig a0, BigInteger a1);

	public abstract TlsSrp6VerifierGenerator CreateSrp6VerifierGenerator(TlsSrpConfig a0);

	public abstract TlsSecret CreateSecret(byte[] a0);

	public abstract TlsSecret GenerateRsaPreMasterSecret(ProtocolVersion a0);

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

	public abstract TlsSecret HkdfInit(int a0);
}

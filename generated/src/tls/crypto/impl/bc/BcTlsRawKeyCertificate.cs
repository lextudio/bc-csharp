namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DHPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.DHPublicKeyParameters;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DsaDigestSigner = Org.BouncyCastle.Crypto.Signers.DsaDigestSigner;
using DsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.DsaPublicKeyParameters;
using ECDsaSigner = Org.BouncyCastle.Crypto.Signers.ECDsaSigner;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using Ed25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PublicKeyParameters;
using Ed25519Signer = Org.BouncyCastle.Crypto.Signers.Ed25519Signer;
using Ed448PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed448PublicKeyParameters;
using Ed448Signer = Org.BouncyCastle.Crypto.Signers.Ed448Signer;
using HashAlgorithm = Org.BouncyCastle.Tls.HashAlgorithm;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using KeyUsage = Org.BouncyCastle.Asn1.X509.KeyUsage;
using LegacyTls13Verifier = Org.BouncyCastle.Tls.Crypto.Impl.LegacyTls13Verifier;
using MLDsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaPublicKeyParameters;
using MLDsaSigner = Org.BouncyCastle.Crypto.Signers.MLDsaSigner;
using MessageSignerAdapter = Org.BouncyCastle.Pqc.Crypto.MessageSignerAdapter;
using ParametersWithID = Org.BouncyCastle.Crypto.Parameters.ParametersWithID;
using PqcUtilities = Org.BouncyCastle.Tls.Crypto.Impl.PqcUtilities;
using PssSigner = Org.BouncyCastle.Crypto.Signers.PssSigner;
using PublicKeyReader = Org.BouncyCastle.Crypto.Utilities.PublicKeyReader;
using RsaDigestSigner = Org.BouncyCastle.Crypto.Signers.RsaDigestSigner;
using RsaEngine = Org.BouncyCastle.Crypto.Engines.RsaEngine;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using RsaUtilities = Org.BouncyCastle.Tls.Crypto.Impl.RsaUtilities;
using SM2Signer = Org.BouncyCastle.Crypto.Signers.SM2Signer;
using SignatureAlgorithm = Org.BouncyCastle.Tls.SignatureAlgorithm;
using SignatureScheme = Org.BouncyCastle.Tls.SignatureScheme;
using SlhDsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaPublicKeyParameters;
using SlhDsaSigner = Org.BouncyCastle.Crypto.Signers.SlhDsaSigner;
using Strings = Org.BouncyCastle.Utilities.Strings;
using ITls13Verifier = Org.BouncyCastle.Tls.Crypto.ITls13Verifier;
using ITlsCertificate = Org.BouncyCastle.Tls.Crypto.ITlsCertificate;
using TlsCertificateRole = Org.BouncyCastle.Tls.Crypto.TlsCertificateRole;
using TlsCryptoUtilities = Org.BouncyCastle.Tls.Crypto.TlsCryptoUtilities;
using ITlsEncryptor = Org.BouncyCastle.Tls.Crypto.ITlsEncryptor;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;
using TlsUtilities = Org.BouncyCastle.Tls.TlsUtilities;
using ITlsVerifier = Org.BouncyCastle.Tls.Crypto.ITlsVerifier;

/// <summary>Implementation class for a single X.509 certificate based on the BC light-weight API.</summary>
public partial class BcTlsRawKeyCertificate : ITlsCertificate {
	protected readonly BcTlsCrypto m_crypto;

	protected readonly global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo m_keyInfo;

	protected DHPublicKeyParameters m_pubKeyDH = null;

	protected ECPublicKeyParameters m_pubKeyEC = null;

	protected Ed25519PublicKeyParameters m_pubKeyEd25519 = null;

	protected Ed448PublicKeyParameters m_pubKeyEd448 = null;

	protected RsaKeyParameters pubKeyRSA = null;

	public BcTlsRawKeyCertificate(BcTlsCrypto crypto, byte[] keyInfo) : this(crypto, global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo.GetInstance(keyInfo)) {
	}

	public BcTlsRawKeyCertificate(BcTlsCrypto crypto, global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo keyInfo) {
		this.m_crypto = crypto;
		this.m_keyInfo = keyInfo;
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo SubjectPublicKeyInfo {
		get {
			return m_keyInfo;
		}
	}

	public virtual ITlsEncryptor CreateEncryptor(int tlsCertificateRole) {
		ValidateKeyUsage(KeyUsage.KeyEncipherment);
		switch (tlsCertificateRole) {
		case TlsCertificateRole.RsaEncryption:
			{
				this.pubKeyRSA = PubKeyRsa;
				return new BcTlsRsaEncryptor(m_crypto, pubKeyRSA);
			}
			// TODO[gmssl]
			//        case TlsCertificateRole.SM2_ENCRYPTION:
			//        {
			//            this.pubKeyEC = getPubKeyEC();
			//            return new BcTlsSM2Encryptor(crypto, pubKeyEC);
			//        }
		}
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public virtual ITlsVerifier CreateVerifier(short signatureAlgorithm) {
		switch (signatureAlgorithm) {
		case SignatureAlgorithm.ed25519:
		case SignatureAlgorithm.ed448:
			{
				int signatureScheme = SignatureScheme.From(HashAlgorithm.Intrinsic, signatureAlgorithm);
				ITls13Verifier tls13Verifier = CreateVerifier(signatureScheme);
				return new LegacyTls13Verifier(signatureScheme, tls13Verifier);
			}
		}
		ValidateKeyUsage(KeyUsage.DigitalSignature);
		switch (signatureAlgorithm) {
		case SignatureAlgorithm.dsa:
			return new BcTlsDsaVerifier(m_crypto, PubKeyDss);
		case SignatureAlgorithm.ecdsa:
			return new BcTlsECDsaVerifier(m_crypto, PubKeyEC);
		case SignatureAlgorithm.rsa:
			{
				ValidateRsa_Pkcs1();
				return new BcTlsRsaVerifier(m_crypto, PubKeyRsa);
			}
		case SignatureAlgorithm.rsa_pss_pss_sha256:
		case SignatureAlgorithm.rsa_pss_pss_sha384:
		case SignatureAlgorithm.rsa_pss_pss_sha512:
			{
				ValidateRsa_Pss_Pss(signatureAlgorithm);
				int signatureScheme = SignatureScheme.From(HashAlgorithm.Intrinsic, signatureAlgorithm);
				return new BcTlsRsaPssVerifier(m_crypto, PubKeyRsa, signatureScheme);
			}
		case SignatureAlgorithm.rsa_pss_rsae_sha256:
		case SignatureAlgorithm.rsa_pss_rsae_sha384:
		case SignatureAlgorithm.rsa_pss_rsae_sha512:
			{
				ValidateRsa_Pss_Rsae();
				int signatureScheme = SignatureScheme.From(HashAlgorithm.Intrinsic, signatureAlgorithm);
				return new BcTlsRsaPssVerifier(m_crypto, PubKeyRsa, signatureScheme);
			}
		// TODO[RFC 9189]
		case SignatureAlgorithm.gostr34102012_256:
		case SignatureAlgorithm.gostr34102012_512:
		default:
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	public virtual ITls13Verifier CreateVerifier(int signatureScheme) {
		ValidateKeyUsage(KeyUsage.DigitalSignature);
		switch (signatureScheme) {
		case SignatureScheme.ecdsa_brainpoolP256r1tls13_sha256:
		case SignatureScheme.ecdsa_brainpoolP384r1tls13_sha384:
		case SignatureScheme.ecdsa_brainpoolP512r1tls13_sha512:
		case SignatureScheme.ecdsa_secp256r1_sha256:
		case SignatureScheme.ecdsa_secp384r1_sha384:
		case SignatureScheme.ecdsa_secp521r1_sha512:
		case SignatureScheme.ecdsa_sha1:
			{
				int cryptoHashAlgorithm = SignatureScheme.GetCryptoHashAlgorithm(signatureScheme);
				IDigest digest = m_crypto.CreateDigest(cryptoHashAlgorithm);
				ISigner verifier = new DsaDigestSigner(new ECDsaSigner(), digest);
				verifier.Init(false, PubKeyEC);
				return new BcTls13Verifier(verifier);
			}
		case SignatureScheme.ed25519:
			{
				Ed25519Signer verifier = new Ed25519Signer();
				verifier.Init(false, PubKeyEd25519);
				return new BcTls13Verifier(verifier);
			}
		case SignatureScheme.ed448:
			{
				Ed448Signer verifier = new Ed448Signer(TlsUtilities.EmptyBytes);
				verifier.Init(false, PubKeyEd448);
				return new BcTls13Verifier(verifier);
			}
		case SignatureScheme.rsa_pkcs1_sha1:
		case SignatureScheme.rsa_pkcs1_sha256:
		case SignatureScheme.rsa_pkcs1_sha384:
		case SignatureScheme.rsa_pkcs1_sha512:
			{
				ValidateRsa_Pkcs1();
				int cryptoHashAlgorithm = SignatureScheme.GetCryptoHashAlgorithm(signatureScheme);
				IDigest digest = m_crypto.CreateDigest(cryptoHashAlgorithm);
				RsaDigestSigner verifier = new RsaDigestSigner(digest, TlsCryptoUtilities.GetOidForHash(cryptoHashAlgorithm));
				verifier.Init(false, PubKeyRsa);
				return new BcTls13Verifier(verifier);
			}
		case SignatureScheme.rsa_pss_pss_sha256:
		case SignatureScheme.rsa_pss_pss_sha384:
		case SignatureScheme.rsa_pss_pss_sha512:
			{
				ValidateRsa_Pss_Pss(SignatureScheme.GetSignatureAlgorithm(signatureScheme));
				int cryptoHashAlgorithm = SignatureScheme.GetCryptoHashAlgorithm(signatureScheme);
				IDigest digest = m_crypto.CreateDigest(cryptoHashAlgorithm);
				PssSigner verifier = new PssSigner(new RsaEngine(), digest, digest.GetDigestSize());
				verifier.Init(false, PubKeyRsa);
				return new BcTls13Verifier(verifier);
			}
		case SignatureScheme.rsa_pss_rsae_sha256:
		case SignatureScheme.rsa_pss_rsae_sha384:
		case SignatureScheme.rsa_pss_rsae_sha512:
			{
				ValidateRsa_Pss_Rsae();
				int cryptoHashAlgorithm = SignatureScheme.GetCryptoHashAlgorithm(signatureScheme);
				IDigest digest = m_crypto.CreateDigest(cryptoHashAlgorithm);
				PssSigner verifier = new PssSigner(new RsaEngine(), digest, digest.GetDigestSize());
				verifier.Init(false, PubKeyRsa);
				return new BcTls13Verifier(verifier);
			}
		// RFC 8998
		case SignatureScheme.sm2sig_sm3:
			{
				byte[] identifier = Strings.ToByteArray("TLSv1.3+GM+Cipher+Suite");
				ParametersWithID parametersWithID = new ParametersWithID(PubKeyEC, identifier);
				SM2Signer verifier = new SM2Signer();
				verifier.Init(false, parametersWithID);
				return new BcTls13Verifier(verifier);
			}
		case SignatureScheme.mldsa44:
		case SignatureScheme.mldsa65:
		case SignatureScheme.mldsa87:
			{
				DerObjectIdentifier mlDsaAlgOid = PqcUtilities.GetMLDsaObjectidentifier(signatureScheme);
				ValidateMLDsa(mlDsaAlgOid);
				MLDsaPublicKeyParameters publicKey = PubKeyMLDsa;
				MLDsaSigner verifier = new MLDsaSigner();
				verifier.Init(false, publicKey);
				return new BcTls13Verifier(verifier);
			}
		case SignatureScheme.DRAFT_slhdsa_sha2_128s:
		case SignatureScheme.DRAFT_slhdsa_sha2_128f:
		case SignatureScheme.DRAFT_slhdsa_sha2_192s:
		case SignatureScheme.DRAFT_slhdsa_sha2_192f:
		case SignatureScheme.DRAFT_slhdsa_sha2_256s:
		case SignatureScheme.DRAFT_slhdsa_sha2_256f:
		case SignatureScheme.DRAFT_slhdsa_shake_128s:
		case SignatureScheme.DRAFT_slhdsa_shake_128f:
		case SignatureScheme.DRAFT_slhdsa_shake_192s:
		case SignatureScheme.DRAFT_slhdsa_shake_192f:
		case SignatureScheme.DRAFT_slhdsa_shake_256s:
		case SignatureScheme.DRAFT_slhdsa_shake_256f:
			{
				DerObjectIdentifier slhDsaAlgOid = PqcUtilities.GetSlhDsaObjectidentifier(signatureScheme);
				ValidateSlhDsa(slhDsaAlgOid);
				SlhDsaPublicKeyParameters publicKey = PubKeySlhDsa;
				SlhDsaSigner verifier = new SlhDsaSigner();
				verifier.Init(false, publicKey);
				return new BcTls13Verifier(new MessageSignerAdapter(verifier));
			}
		default:
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	public virtual byte[] Encoded {
		get {
			return m_keyInfo.GetEncoded(IAsn1Encoding.Der);
		}
	}

	public virtual byte[] GetExtension(DerObjectIdentifier extensionOID) {
		return null;
	}

	public virtual BigInteger SerialNumber {
		get {
			return null;
		}
	}

	public virtual string SigAlgOid {
		get {
			return null;
		}
	}

	public virtual Asn1Encodable SigAlgParams {
		get {
			return null;
		}
	}

	public virtual short LegacySignatureAlgorithm {
		get {
			AsymmetricKeyParameter publicKey = PublicKey;
			if (publicKey.IsPrivate) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			if (!SupportsKeyUsage(KeyUsage.DigitalSignature)) {
				return unchecked((short)(-1));
			}
			/*
			 * RFC 5246 7.4.6. Client Certificate
			 */
			/*
			 * RSA public key; the certificate MUST allow the key to be used for signing with the
			 * signature scheme and hash algorithm that will be employed in the certificate verify
			 * message.
			 */
			if (publicKey is RsaKeyParameters) {
				return SignatureAlgorithm.rsa;
			}
			/*
			 * DSA public key; the certificate MUST allow the key to be used for signing with the
			 * hash algorithm that will be employed in the certificate verify message.
			 */
			if (publicKey is DsaPublicKeyParameters) {
				return SignatureAlgorithm.dsa;
			}
			/*
			 * ECDSA-capable public key; the certificate MUST allow the key to be used for signing
			 * with the hash algorithm that will be employed in the certificate verify message; the
			 * public key MUST use a curve and point format supported by the server.
			 */
			if (publicKey is ECPublicKeyParameters) {
				// TODO Check the curve and point format
				return SignatureAlgorithm.ecdsa;
			}
			return unchecked((short)(-1));
		}
	}

	public virtual DHPublicKeyParameters PubKeyDH {
		get {
			try {
				return (DHPublicKeyParameters)PublicKey;
			}
			catch (System.InvalidCastException e) {
				throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not DH", e);
			}
		}
	}

	public virtual DsaPublicKeyParameters PubKeyDss {
		get {
			try {
				return (DsaPublicKeyParameters)PublicKey;
			}
			catch (System.InvalidCastException e) {
				throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not DSS", e);
			}
		}
	}

	public virtual ECPublicKeyParameters PubKeyEC {
		get {
			try {
				return (ECPublicKeyParameters)PublicKey;
			}
			catch (System.InvalidCastException e) {
				throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not EC", e);
			}
		}
	}

	public virtual Ed25519PublicKeyParameters PubKeyEd25519 {
		get {
			try {
				return (Ed25519PublicKeyParameters)PublicKey;
			}
			catch (System.InvalidCastException e) {
				throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not Ed25519", e);
			}
		}
	}

	public virtual Ed448PublicKeyParameters PubKeyEd448 {
		get {
			try {
				return (Ed448PublicKeyParameters)PublicKey;
			}
			catch (System.InvalidCastException e) {
				throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not Ed448", e);
			}
		}
	}

	public virtual MLDsaPublicKeyParameters PubKeyMLDsa {
		get {
			try {
				return (MLDsaPublicKeyParameters)PublicKey;
			}
			catch (System.InvalidCastException e) {
				throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not ML-DSA", e);
			}
		}
	}

	public virtual SlhDsaPublicKeyParameters PubKeySlhDsa {
		get {
			try {
				return (SlhDsaPublicKeyParameters)PublicKey;
			}
			catch (System.InvalidCastException e) {
				throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not SLH-DSA", e);
			}
		}
	}

	public virtual RsaKeyParameters PubKeyRsa {
		get {
			try {
				return (RsaKeyParameters)PublicKey;
			}
			catch (System.InvalidCastException e) {
				throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not RSA", e);
			}
		}
	}

	public virtual bool SupportsSignatureAlgorithm(short signatureAlgorithm) {
		return SupportsSignatureAlgorithm(signatureAlgorithm, KeyUsage.DigitalSignature);
	}

	public virtual bool SupportsSignatureAlgorithmCA(short signatureAlgorithm) {
		return SupportsSignatureAlgorithm(signatureAlgorithm, KeyUsage.KeyCertSign);
	}

	public virtual ITlsCertificate CheckUsageInRole(int tlsCertificateRole) {
		switch (tlsCertificateRole) {
		case TlsCertificateRole.Dh:
			{
				ValidateKeyUsage(KeyUsage.KeyAgreement);
				this.m_pubKeyDH = PubKeyDH;
				return this;
			}
		case TlsCertificateRole.Ecdh:
			{
				ValidateKeyUsage(KeyUsage.KeyAgreement);
				this.m_pubKeyEC = PubKeyEC;
				return this;
			}
		}
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	protected virtual AsymmetricKeyParameter PublicKey {
		get {
			try {
				return PublicKeyReader.CreateKey(m_keyInfo);
			}
			catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
				throw new TlsFatalAlert(AlertDescription.unsupported_certificate, e);
			}
		}
	}

	protected virtual bool SupportsKeyUsage(int keyUsageBit) {
		return true;
	}

	protected virtual bool SupportsMLDsa(DerObjectIdentifier mlDsaAlgOid) {
		AlgorithmIdentifier pubKeyAlgID = m_keyInfo.Algorithm;
		return PqcUtilities.SupportsMLDsa(pubKeyAlgID, mlDsaAlgOid);
	}

	protected virtual bool SupportsRsa_Pkcs1() {
		AlgorithmIdentifier pubKeyAlgID = m_keyInfo.Algorithm;
		return RsaUtilities.SupportsPkcs1(pubKeyAlgID);
	}

	protected virtual bool SupportsRsa_Pss_Pss(short signatureAlgorithm) {
		AlgorithmIdentifier pubKeyAlgID = m_keyInfo.Algorithm;
		return RsaUtilities.SupportsPss_Pss(signatureAlgorithm, pubKeyAlgID);
	}

	protected virtual bool SupportsRsa_Pss_Rsae() {
		AlgorithmIdentifier pubKeyAlgID = m_keyInfo.Algorithm;
		return RsaUtilities.SupportsPss_Rsae(pubKeyAlgID);
	}

	protected virtual bool SupportsSlhDsa(DerObjectIdentifier slhDsaAlgOid) {
		AlgorithmIdentifier pubKeyAlgID = m_keyInfo.Algorithm;
		return PqcUtilities.SupportsSlhDsa(pubKeyAlgID, slhDsaAlgOid);
	}

	protected virtual bool SupportsSignatureAlgorithm(short signatureAlgorithm, int keyUsage) {
		if (!SupportsKeyUsage(keyUsage)) {
			return false;
		}
		AsymmetricKeyParameter publicKey = PublicKey;
		switch (signatureAlgorithm) {
		case SignatureAlgorithm.rsa:
			return SupportsRsa_Pkcs1() && publicKey is RsaKeyParameters;
		case SignatureAlgorithm.dsa:
			return publicKey is DsaPublicKeyParameters;
		case SignatureAlgorithm.ecdsa:
		case SignatureAlgorithm.ecdsa_brainpoolP256r1tls13_sha256:
		case SignatureAlgorithm.ecdsa_brainpoolP384r1tls13_sha384:
		case SignatureAlgorithm.ecdsa_brainpoolP512r1tls13_sha512:
			return publicKey is ECPublicKeyParameters;
		case SignatureAlgorithm.ed25519:
			return publicKey is Ed25519PublicKeyParameters;
		case SignatureAlgorithm.ed448:
			return publicKey is Ed448PublicKeyParameters;
		case SignatureAlgorithm.rsa_pss_rsae_sha256:
		case SignatureAlgorithm.rsa_pss_rsae_sha384:
		case SignatureAlgorithm.rsa_pss_rsae_sha512:
			return SupportsRsa_Pss_Rsae() && publicKey is RsaKeyParameters;
		case SignatureAlgorithm.rsa_pss_pss_sha256:
		case SignatureAlgorithm.rsa_pss_pss_sha384:
		case SignatureAlgorithm.rsa_pss_pss_sha512:
			return SupportsRsa_Pss_Pss(signatureAlgorithm) && publicKey is RsaKeyParameters;
		// TODO[RFC 9189]
		case SignatureAlgorithm.gostr34102012_256:
		case SignatureAlgorithm.gostr34102012_512:
		default:
			return false;
		}
	}

	public virtual void ValidateKeyUsage(int keyUsageBit) {
		if (!SupportsKeyUsage(keyUsageBit)) {
			switch (keyUsageBit) {
			case KeyUsage.DigitalSignature:
				throw new TlsFatalAlert(AlertDescription.certificate_unknown, "KeyUsage does not allow digital signatures");
			case KeyUsage.KeyAgreement:
				throw new TlsFatalAlert(AlertDescription.certificate_unknown, "KeyUsage does not allow key agreement");
			case KeyUsage.KeyEncipherment:
				throw new TlsFatalAlert(AlertDescription.certificate_unknown, "KeyUsage does not allow key encipherment");
			default:
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
		}
	}

	protected virtual void ValidateMLDsa(DerObjectIdentifier mlDsaAlgOid) {
		if (!SupportsMLDsa(mlDsaAlgOid)) {
			throw new TlsFatalAlert(AlertDescription.certificate_unknown, "No support for ML-DSA signature scheme");
		}
	}

	protected virtual void ValidateRsa_Pkcs1() {
		if (!SupportsRsa_Pkcs1()) {
			throw new TlsFatalAlert(AlertDescription.certificate_unknown, "No support for rsa_pkcs1 signature schemes");
		}
	}

	protected virtual void ValidateRsa_Pss_Pss(short signatureAlgorithm) {
		if (!SupportsRsa_Pss_Pss(signatureAlgorithm)) {
			throw new TlsFatalAlert(AlertDescription.certificate_unknown, "No support for rsa_pss_pss signature schemes");
		}
	}

	protected virtual void ValidateRsa_Pss_Rsae() {
		if (!SupportsRsa_Pss_Rsae()) {
			throw new TlsFatalAlert(AlertDescription.certificate_unknown, "No support for rsa_pss_rsae signature schemes");
		}
	}

	protected virtual void ValidateSlhDsa(DerObjectIdentifier slhDsaAlgOid) {
		if (!SupportsSlhDsa(slhDsaAlgOid)) {
			throw new TlsFatalAlert(AlertDescription.certificate_unknown, "No support for SLH-DSA signature scheme");
		}
	}
}

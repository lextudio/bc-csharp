namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AbstractTlsCrypto = Org.BouncyCastle.Tls.Crypto.Impl.AbstractTlsCrypto;
using AesEngine = Org.BouncyCastle.Crypto.Engines.AesEngine;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using AriaEngine = Org.BouncyCastle.Crypto.Engines.AriaEngine;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CamelliaEngine = Org.BouncyCastle.Crypto.Engines.CamelliaEngine;
using CbcBlockCipher = Org.BouncyCastle.Crypto.Modes.CbcBlockCipher;
using CcmBlockCipher = Org.BouncyCastle.Crypto.Modes.CcmBlockCipher;
using CertificateType = Org.BouncyCastle.Tls.CertificateType;
using CryptoHashAlgorithm = Org.BouncyCastle.Tls.Crypto.CryptoHashAlgorithm;
using CryptoSignatureAlgorithm = Org.BouncyCastle.Tls.Crypto.CryptoSignatureAlgorithm;
using DesEdeEngine = Org.BouncyCastle.Crypto.Engines.DesEdeEngine;
using DigestRandomGenerator = Org.BouncyCastle.Crypto.Prng.DigestRandomGenerator;
using EncryptionAlgorithm = Org.BouncyCastle.Tls.EncryptionAlgorithm;
using GcmBlockCipher = Org.BouncyCastle.Crypto.Modes.GcmBlockCipher;
using Gost3411_2012_256Digest = Org.BouncyCastle.Crypto.Digests.Gost3411_2012_256Digest;
using HMac = Org.BouncyCastle.Crypto.Macs.HMac;
using HashAlgorithm = Org.BouncyCastle.Tls.HashAlgorithm;
using IAeadBlockCipher = Org.BouncyCastle.Crypto.Modes.IAeadBlockCipher;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using MD5Digest = Org.BouncyCastle.Crypto.Digests.MD5Digest;
using MacAlgorithm = Org.BouncyCastle.Tls.MacAlgorithm;
using NamedGroup = Org.BouncyCastle.Tls.NamedGroup;
using ProtocolVersion = Org.BouncyCastle.Tls.ProtocolVersion;
using SM3Digest = Org.BouncyCastle.Crypto.Digests.SM3Digest;
using SM4Engine = Org.BouncyCastle.Crypto.Engines.SM4Engine;
using SeedEngine = Org.BouncyCastle.Crypto.Engines.SeedEngine;
using Sha1Digest = Org.BouncyCastle.Crypto.Digests.Sha1Digest;
using Sha224Digest = Org.BouncyCastle.Crypto.Digests.Sha224Digest;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;
using Sha384Digest = Org.BouncyCastle.Crypto.Digests.Sha384Digest;
using Sha512Digest = Org.BouncyCastle.Crypto.Digests.Sha512Digest;
using SignatureAlgorithm = Org.BouncyCastle.Tls.SignatureAlgorithm;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;
using SignatureScheme = Org.BouncyCastle.Tls.SignatureScheme;
using Srp6Client = Org.BouncyCastle.Crypto.Agreement.Srp.Srp6Client;
using Srp6GroupParameters = Org.BouncyCastle.Crypto.Parameters.Srp6GroupParameters;
using Srp6Server = Org.BouncyCastle.Crypto.Agreement.Srp.Srp6Server;
using Srp6VerifierGenerator = Org.BouncyCastle.Crypto.Agreement.Srp.Srp6VerifierGenerator;
using Tls13NullCipher = Org.BouncyCastle.Tls.Crypto.Impl.Tls13NullCipher;
using TlsAeadCipher = Org.BouncyCastle.Tls.Crypto.Impl.TlsAeadCipher;
using TlsBlockCipher = Org.BouncyCastle.Tls.Crypto.Impl.TlsBlockCipher;
using TlsCertificate = Org.BouncyCastle.Tls.Crypto.TlsCertificate;
using TlsCipher = Org.BouncyCastle.Tls.Crypto.TlsCipher;
using TlsCryptoParameters = Org.BouncyCastle.Tls.Crypto.TlsCryptoParameters;
using TlsCryptoUtilities = Org.BouncyCastle.Tls.Crypto.TlsCryptoUtilities;
using TlsDHConfig = Org.BouncyCastle.Tls.Crypto.TlsDHConfig;
using TlsDHDomain = Org.BouncyCastle.Tls.Crypto.TlsDHDomain;
using TlsECConfig = Org.BouncyCastle.Tls.Crypto.TlsECConfig;
using TlsECDomain = Org.BouncyCastle.Tls.Crypto.TlsECDomain;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;
using TlsHash = Org.BouncyCastle.Tls.Crypto.TlsHash;
using TlsHmac = Org.BouncyCastle.Tls.Crypto.TlsHmac;
using TlsImplUtilities = Org.BouncyCastle.Tls.Crypto.Impl.TlsImplUtilities;
using TlsKemConfig = Org.BouncyCastle.Tls.Crypto.TlsKemConfig;
using TlsKemDomain = Org.BouncyCastle.Tls.Crypto.TlsKemDomain;
using TlsNonceGenerator = Org.BouncyCastle.Tls.Crypto.TlsNonceGenerator;
using TlsNullCipher = Org.BouncyCastle.Tls.Crypto.Impl.TlsNullCipher;
using TlsSecret = Org.BouncyCastle.Tls.Crypto.TlsSecret;
using TlsSrp6Client = Org.BouncyCastle.Tls.Crypto.TlsSrp6Client;
using TlsSrp6Server = Org.BouncyCastle.Tls.Crypto.TlsSrp6Server;
using TlsSrp6VerifierGenerator = Org.BouncyCastle.Tls.Crypto.TlsSrp6VerifierGenerator;
using TlsSrpConfig = Org.BouncyCastle.Tls.Crypto.TlsSrpConfig;
using TlsUtilities = Org.BouncyCastle.Tls.TlsUtilities;

/*
 * Class for providing cryptographic services for TLS based on implementations in the BC light-weight API.
 * <p>
 *     This class provides default implementations for everything. If you need to customise it, extend the class
 *     and override the appropriate methods.
 * </p>
 */
public partial class BcTlsCrypto : AbstractTlsCrypto {
	private readonly global::Org.BouncyCastle.Security.SecureRandom entropySource;

	// TODO[tls] Better default SecureRandom?
	public BcTlsCrypto() : this(new global::Org.BouncyCastle.Security.SecureRandom()) {
	}

	public BcTlsCrypto(global::Org.BouncyCastle.Security.SecureRandom entropySource) {
		this.entropySource = entropySource;
	}

	internal virtual BcTlsSecret AdoptLocalSecret(byte[] data) {
		return new BcTlsSecret(this, data);
	}

	public override global::Org.BouncyCastle.Security.SecureRandom SecureRandom {
		get {
			return entropySource;
		}
	}

	public override TlsCertificate CreateCertificate(byte[] encoding) {
		return CreateCertificate(CertificateType.X509, encoding);
	}

	public override TlsCertificate CreateCertificate(short type, byte[] encoding) {
		switch (type) {
		case CertificateType.X509:
			return new BcTlsCertificate(this, encoding);
		case CertificateType.RawPublicKey:
			return new BcTlsRawKeyCertificate(this, encoding);
		default:
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	public override TlsCipher CreateCipher(TlsCryptoParameters cryptoParams, int encryptionAlgorithm, int macAlgorithm) {
		switch (encryptionAlgorithm) {
		case EncryptionAlgorithm.AES_128_CBC:
		case EncryptionAlgorithm.ARIA_128_CBC:
		case EncryptionAlgorithm.CAMELLIA_128_CBC:
		case EncryptionAlgorithm.SEED_CBC:
		case EncryptionAlgorithm.SM4_CBC:
			return CreateCipher_Cbc(cryptoParams, encryptionAlgorithm, 16, macAlgorithm);
		case EncryptionAlgorithm._3DES_EDE_CBC:
			return CreateCipher_Cbc(cryptoParams, encryptionAlgorithm, 24, macAlgorithm);
		case EncryptionAlgorithm.AES_256_CBC:
		case EncryptionAlgorithm.ARIA_256_CBC:
		case EncryptionAlgorithm.CAMELLIA_256_CBC:
			return CreateCipher_Cbc(cryptoParams, encryptionAlgorithm, 32, macAlgorithm);
		case EncryptionAlgorithm.AES_128_CCM:
			// NOTE: Ignores macAlgorithm
			return CreateCipher_Aes_Ccm(cryptoParams, 16, 16);
		case EncryptionAlgorithm.AES_128_CCM_8:
			// NOTE: Ignores macAlgorithm
			return CreateCipher_Aes_Ccm(cryptoParams, 16, 8);
		case EncryptionAlgorithm.AES_128_GCM:
			// NOTE: Ignores macAlgorithm
			return CreateCipher_Aes_Gcm(cryptoParams, 16, 16);
		case EncryptionAlgorithm.AES_256_CCM:
			// NOTE: Ignores macAlgorithm
			return CreateCipher_Aes_Ccm(cryptoParams, 32, 16);
		case EncryptionAlgorithm.AES_256_CCM_8:
			// NOTE: Ignores macAlgorithm
			return CreateCipher_Aes_Ccm(cryptoParams, 32, 8);
		case EncryptionAlgorithm.AES_256_GCM:
			// NOTE: Ignores macAlgorithm
			return CreateCipher_Aes_Gcm(cryptoParams, 32, 16);
		case EncryptionAlgorithm.ARIA_128_GCM:
			// NOTE: Ignores macAlgorithm
			return CreateCipher_Aria_Gcm(cryptoParams, 16, 16);
		case EncryptionAlgorithm.ARIA_256_GCM:
			// NOTE: Ignores macAlgorithm
			return CreateCipher_Aria_Gcm(cryptoParams, 32, 16);
		case EncryptionAlgorithm.CAMELLIA_128_GCM:
			// NOTE: Ignores macAlgorithm
			return CreateCipher_Camellia_Gcm(cryptoParams, 16, 16);
		case EncryptionAlgorithm.CAMELLIA_256_GCM:
			// NOTE: Ignores macAlgorithm
			return CreateCipher_Camellia_Gcm(cryptoParams, 32, 16);
		case EncryptionAlgorithm.CHACHA20_POLY1305:
			// NOTE: Ignores macAlgorithm
			return CreateChaCha20Poly1305(cryptoParams);
		case EncryptionAlgorithm.NULL:
			return CreateNullCipher(cryptoParams, macAlgorithm);
		case EncryptionAlgorithm.NULL_HMAC_SHA256:
			// NOTE: Ignores macAlgorithm
			return Create13NullCipher(cryptoParams, MacAlgorithm.hmac_sha256);
		case EncryptionAlgorithm.NULL_HMAC_SHA384:
			// NOTE: Ignores macAlgorithm
			return Create13NullCipher(cryptoParams, MacAlgorithm.hmac_sha384);
		case EncryptionAlgorithm.SM4_CCM:
			// NOTE: Ignores macAlgorithm
			return CreateCipher_SM4_Ccm(cryptoParams);
		case EncryptionAlgorithm.SM4_GCM:
			// NOTE: Ignores macAlgorithm
			return CreateCipher_SM4_Gcm(cryptoParams);
		case EncryptionAlgorithm._28147_CNT_IMIT:
		case EncryptionAlgorithm.DES40_CBC:
		case EncryptionAlgorithm.DES_CBC:
		case EncryptionAlgorithm.IDEA_CBC:
		case EncryptionAlgorithm.KUZNYECHIK_CTR_OMAC:
		case EncryptionAlgorithm.MAGMA_CTR_OMAC:
		case EncryptionAlgorithm.RC2_CBC_40:
		case EncryptionAlgorithm.RC4_128:
		case EncryptionAlgorithm.RC4_40:
		default:
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	public override TlsDHDomain CreateDHDomain(TlsDHConfig dhConfig) {
		return new BcTlsDHDomain(this, dhConfig);
	}

	public override TlsECDomain CreateECDomain(TlsECConfig ecConfig) {
		switch (ecConfig.NamedGroup) {
		case NamedGroup.x25519:
			return new BcX25519Domain(this);
		case NamedGroup.x448:
			return new BcX448Domain(this);
		default:
			return new BcTlsECDomain(this, ecConfig);
		}
	}

	public override TlsKemDomain CreateKemDomain(TlsKemConfig kemConfig) {
		return new BcTlsMLKemDomain(this, kemConfig);
	}

	public override TlsNonceGenerator CreateNonceGenerator(byte[] additionalSeedMaterial) {
		int cryptoHashAlgorithm = CryptoHashAlgorithm.sha256;
		IDigest digest = CreateDigest(cryptoHashAlgorithm);
		byte[] seed = new byte[TlsCryptoUtilities.GetHashOutputSize(cryptoHashAlgorithm)];
		SecureRandom.NextBytes(seed);
		DigestRandomGenerator nonceGen = new DigestRandomGenerator(digest);
		nonceGen.AddSeedMaterial(additionalSeedMaterial);
		nonceGen.AddSeedMaterial(seed);
		return new BcTlsNonceGenerator(nonceGen);
	}

	public override bool HasAnyStreamVerifiers(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> signatureAndHashAlgorithms) {
		Vector<object> signatureAndHashAlgorithms_ = Org.BouncyCastle.Sharpen.NetCollections.From(signatureAndHashAlgorithms, (Vector<object>)null);
		for (int i = 0, count = signatureAndHashAlgorithms_.Size(); i < count; ++i) {
			SignatureAndHashAlgorithm algorithm = (SignatureAndHashAlgorithm)signatureAndHashAlgorithms_.ElementAt(i);
			switch (SignatureScheme.From(algorithm)) {
			case SignatureScheme.ed25519:
			case SignatureScheme.ed448:
				return true;
			}
		}
		return false;
	}

	public override bool HasAnyStreamVerifiersLegacy(short[] clientCertificateTypes) {
		return false;
	}

	public override bool HasCryptoHashAlgorithm(int cryptoHashAlgorithm) {
		switch (cryptoHashAlgorithm) {
		case CryptoHashAlgorithm.md5:
		case CryptoHashAlgorithm.sha1:
		case CryptoHashAlgorithm.sha224:
		case CryptoHashAlgorithm.sha256:
		case CryptoHashAlgorithm.sha384:
		case CryptoHashAlgorithm.sha512:
		case CryptoHashAlgorithm.sm3:
		case CryptoHashAlgorithm.gostr3411_2012_256:
			return true;
		default:
			return false;
		}
	}

	public override bool HasCryptoSignatureAlgorithm(int cryptoSignatureAlgorithm) {
		switch (cryptoSignatureAlgorithm) {
		case CryptoSignatureAlgorithm.rsa:
		case CryptoSignatureAlgorithm.dsa:
		case CryptoSignatureAlgorithm.ecdsa:
		case CryptoSignatureAlgorithm.rsa_pss_rsae_sha256:
		case CryptoSignatureAlgorithm.rsa_pss_rsae_sha384:
		case CryptoSignatureAlgorithm.rsa_pss_rsae_sha512:
		case CryptoSignatureAlgorithm.ed25519:
		case CryptoSignatureAlgorithm.ed448:
		case CryptoSignatureAlgorithm.rsa_pss_pss_sha256:
		case CryptoSignatureAlgorithm.rsa_pss_pss_sha384:
		case CryptoSignatureAlgorithm.rsa_pss_pss_sha512:
		case CryptoSignatureAlgorithm.sm2:
			// RFC 8998
			return true;
		// TODO[RFC 9189]
		case CryptoSignatureAlgorithm.gostr34102012_256:
		case CryptoSignatureAlgorithm.gostr34102012_512:
		default:
			return false;
		}
	}

	public override bool HasDHAgreement() {
		return true;
	}

	public override bool HasECDHAgreement() {
		return true;
	}

	public override bool HasEncryptionAlgorithm(int encryptionAlgorithm) {
		switch (encryptionAlgorithm) {
		case EncryptionAlgorithm._3DES_EDE_CBC:
		case EncryptionAlgorithm.AES_128_CBC:
		case EncryptionAlgorithm.AES_128_CCM:
		case EncryptionAlgorithm.AES_128_CCM_8:
		case EncryptionAlgorithm.AES_128_GCM:
		case EncryptionAlgorithm.AES_256_CBC:
		case EncryptionAlgorithm.AES_256_CCM:
		case EncryptionAlgorithm.AES_256_CCM_8:
		case EncryptionAlgorithm.AES_256_GCM:
		case EncryptionAlgorithm.ARIA_128_CBC:
		case EncryptionAlgorithm.ARIA_128_GCM:
		case EncryptionAlgorithm.ARIA_256_CBC:
		case EncryptionAlgorithm.ARIA_256_GCM:
		case EncryptionAlgorithm.CAMELLIA_128_CBC:
		case EncryptionAlgorithm.CAMELLIA_128_GCM:
		case EncryptionAlgorithm.CAMELLIA_256_CBC:
		case EncryptionAlgorithm.CAMELLIA_256_GCM:
		case EncryptionAlgorithm.CHACHA20_POLY1305:
		case EncryptionAlgorithm.NULL:
		case EncryptionAlgorithm.SEED_CBC:
		case EncryptionAlgorithm.SM4_CBC:
		case EncryptionAlgorithm.SM4_CCM:
		case EncryptionAlgorithm.SM4_GCM:
			return true;
		case EncryptionAlgorithm.NULL_HMAC_SHA256:
			return HasMacAlgorithm(MacAlgorithm.hmac_sha256);
		case EncryptionAlgorithm.NULL_HMAC_SHA384:
			return HasMacAlgorithm(MacAlgorithm.hmac_sha384);
		case EncryptionAlgorithm._28147_CNT_IMIT:
		case EncryptionAlgorithm.DES_CBC:
		case EncryptionAlgorithm.DES40_CBC:
		case EncryptionAlgorithm.IDEA_CBC:
		case EncryptionAlgorithm.KUZNYECHIK_CTR_OMAC:
		case EncryptionAlgorithm.MAGMA_CTR_OMAC:
		case EncryptionAlgorithm.RC2_CBC_40:
		case EncryptionAlgorithm.RC4_128:
		case EncryptionAlgorithm.RC4_40:
		default:
			return false;
		}
	}

	public override bool HasHkdfAlgorithm(int cryptoHashAlgorithm) {
		switch (cryptoHashAlgorithm) {
		case CryptoHashAlgorithm.sha256:
		case CryptoHashAlgorithm.sha384:
		case CryptoHashAlgorithm.sha512:
		case CryptoHashAlgorithm.sm3:
			return true;
		default:
			return false;
		}
	}

	public override bool HasKemAgreement() {
		return true;
	}

	public override bool HasMacAlgorithm(int macAlgorithm) {
		switch (macAlgorithm) {
		case MacAlgorithm.hmac_md5:
		case MacAlgorithm.hmac_sha1:
		case MacAlgorithm.hmac_sha256:
		case MacAlgorithm.hmac_sha384:
		case MacAlgorithm.hmac_sha512:
			return true;
		default:
			return false;
		}
	}

	public override bool HasNamedGroup(int namedGroup) {
		return NamedGroup.RefersToASpecificCurve(namedGroup) || NamedGroup.RefersToASpecificFiniteField(namedGroup) || NamedGroup.RefersToASpecificKem(namedGroup);
	}

	public override bool HasRsaEncryption() {
		return true;
	}

	public override bool HasSignatureAlgorithm(short signatureAlgorithm) {
		switch (signatureAlgorithm) {
		case SignatureAlgorithm.rsa:
		case SignatureAlgorithm.dsa:
		case SignatureAlgorithm.ecdsa:
		case SignatureAlgorithm.ed25519:
		case SignatureAlgorithm.ed448:
		case SignatureAlgorithm.rsa_pss_rsae_sha256:
		case SignatureAlgorithm.rsa_pss_rsae_sha384:
		case SignatureAlgorithm.rsa_pss_rsae_sha512:
		case SignatureAlgorithm.rsa_pss_pss_sha256:
		case SignatureAlgorithm.rsa_pss_pss_sha384:
		case SignatureAlgorithm.rsa_pss_pss_sha512:
		case SignatureAlgorithm.ecdsa_brainpoolP256r1tls13_sha256:
		case SignatureAlgorithm.ecdsa_brainpoolP384r1tls13_sha384:
		case SignatureAlgorithm.ecdsa_brainpoolP512r1tls13_sha512:
			return true;
		// TODO[RFC 9189]
		case SignatureAlgorithm.gostr34102012_256:
		case SignatureAlgorithm.gostr34102012_512:
		default:
			return false;
		}
	}

	public override bool HasSignatureAndHashAlgorithm(SignatureAndHashAlgorithm sigAndHashAlgorithm) {
		int signatureScheme = SignatureScheme.From(sigAndHashAlgorithm);
		if (SignatureScheme.isMLDsa(signatureScheme) || SignatureScheme.IsSlhDsa(signatureScheme)) {
			return HasSignatureScheme(signatureScheme);
		}
		short signature = sigAndHashAlgorithm.Signature;
		switch (sigAndHashAlgorithm.Hash) {
		case HashAlgorithm.md5:
			return SignatureAlgorithm.rsa == signature && HasSignatureAlgorithm(signature);
		default:
			return HasSignatureAlgorithm(signature);
		}
	}

	public override bool HasSignatureScheme(int signatureScheme) {
		switch (signatureScheme) {
		case SignatureScheme.mldsa44:
		case SignatureScheme.mldsa65:
		case SignatureScheme.mldsa87:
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
		case SignatureScheme.sm2sig_sm3:
			return true;
		default:
			{
				short signature = SignatureScheme.GetSignatureAlgorithm(signatureScheme);
				switch (SignatureScheme.GetCryptoHashAlgorithm(signatureScheme)) {
				case CryptoHashAlgorithm.md5:
					return SignatureAlgorithm.rsa == signature && HasSignatureAlgorithm(signature);
				default:
					return HasSignatureAlgorithm(signature);
				}
			}
			break;
		}
	}

	public override bool HasSrpAuthentication() {
		return true;
	}

	public override TlsSecret CreateHybridSecret(TlsSecret s1, TlsSecret s2) {
		return AdoptLocalSecret(Arrays.Concatenate(s1.Extract(), s2.Extract()));
	}

	public override TlsSecret CreateSecret(byte[] data) {
		try {
			return AdoptLocalSecret(Arrays.Clone(data));
		}
		finally {
			// TODO[tls-ops] Add this after checking all callers
			//            if (data != null)
			//            {
			//                Arrays.fill(data, (byte)0);
			//            }
		}
	}

	public override TlsSecret GenerateRsaPreMasterSecret(ProtocolVersion version) {
		byte[] data = new byte[48];
		SecureRandom.NextBytes(data);
		TlsUtilities.WriteVersion(version, data, 0);
		return AdoptLocalSecret(data);
	}

	public virtual IDigest CloneDigest(int cryptoHashAlgorithm, IDigest digest) {
		switch (cryptoHashAlgorithm) {
		case CryptoHashAlgorithm.md5:
			return new MD5Digest((MD5Digest)digest);
		case CryptoHashAlgorithm.sha1:
			return new Sha1Digest((Sha1Digest)digest);
		case CryptoHashAlgorithm.sha224:
			return new Sha224Digest((Sha224Digest)digest);
		case CryptoHashAlgorithm.sha256:
			return Sha256Digest.NewInstance(digest);
		case CryptoHashAlgorithm.sha384:
			return new Sha384Digest((Sha384Digest)digest);
		case CryptoHashAlgorithm.sha512:
			return new Sha512Digest((Sha512Digest)digest);
		case CryptoHashAlgorithm.sm3:
			return new SM3Digest((SM3Digest)digest);
		case CryptoHashAlgorithm.gostr3411_2012_256:
			return new Gost3411_2012_256Digest((Gost3411_2012_256Digest)digest);
		default:
			throw new System.ArgumentException("invalid CryptoHashAlgorithm: " + cryptoHashAlgorithm);
		}
	}

	public virtual IDigest CreateDigest(int cryptoHashAlgorithm) {
		switch (cryptoHashAlgorithm) {
		case CryptoHashAlgorithm.md5:
			return new MD5Digest();
		case CryptoHashAlgorithm.sha1:
			return new Sha1Digest();
		case CryptoHashAlgorithm.sha224:
			return new Sha224Digest();
		case CryptoHashAlgorithm.sha256:
			return new Sha256Digest();
		case CryptoHashAlgorithm.sha384:
			return new Sha384Digest();
		case CryptoHashAlgorithm.sha512:
			return new Sha512Digest();
		case CryptoHashAlgorithm.sm3:
			return new SM3Digest();
		case CryptoHashAlgorithm.gostr3411_2012_256:
			return new Gost3411_2012_256Digest();
		default:
			throw new System.ArgumentException("invalid CryptoHashAlgorithm: " + cryptoHashAlgorithm);
		}
	}

	public override TlsHash CreateHash(int cryptoHashAlgorithm) {
		return new BcTlsHash(this, cryptoHashAlgorithm);
	}

	protected virtual IBlockCipher CreateBlockCipher(int encryptionAlgorithm) {
		switch (encryptionAlgorithm) {
		case EncryptionAlgorithm._3DES_EDE_CBC:
			return CreateDesEdeEngine();
		case EncryptionAlgorithm.AES_128_CBC:
		case EncryptionAlgorithm.AES_256_CBC:
			return CreateAesEngine();
		case EncryptionAlgorithm.ARIA_128_CBC:
		case EncryptionAlgorithm.ARIA_256_CBC:
			return CreateAriaEngine();
		case EncryptionAlgorithm.CAMELLIA_128_CBC:
		case EncryptionAlgorithm.CAMELLIA_256_CBC:
			return CreateCamelliaEngine();
		case EncryptionAlgorithm.SEED_CBC:
			return CreateSeedEngine();
		case EncryptionAlgorithm.SM4_CBC:
			return CreateSM4Engine();
		default:
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	protected virtual IBlockCipher CreateCbcBlockCipher(IBlockCipher blockCipher) {
		return CbcBlockCipher.NewInstance(blockCipher);
	}

	protected virtual IBlockCipher CreateCbcBlockCipher(int encryptionAlgorithm) {
		return CreateCbcBlockCipher(CreateBlockCipher(encryptionAlgorithm));
	}

	protected virtual TlsCipher CreateChaCha20Poly1305(TlsCryptoParameters cryptoParams) {
		return new TlsAeadCipher(cryptoParams, new BcChaCha20Poly1305(true), new BcChaCha20Poly1305(false), 32, 16, TlsAeadCipher.AEAD_CHACHA20_POLY1305, null, new BcTlsChaCha20RecordNumberMask(), new BcTlsChaCha20RecordNumberMask());
	}

	protected virtual TlsAeadCipher CreateCipher_Aes_Ccm(TlsCryptoParameters cryptoParams, int cipherKeySize, int macSize) {
		BcTlsAeadCipherImpl encrypt = new BcTlsAeadCipherImpl(CreateAEADBlockCipher_AES_CCM(), true);
		BcTlsAeadCipherImpl decrypt = new BcTlsAeadCipherImpl(CreateAEADBlockCipher_AES_CCM(), false);
		return new TlsAeadCipher(cryptoParams, encrypt, decrypt, cipherKeySize, macSize, TlsAeadCipher.AEAD_CCM, null, new BcTlsAesRecordNumberMask(CreateAesEngine()), new BcTlsAesRecordNumberMask(CreateAesEngine()));
	}

	protected virtual TlsAeadCipher CreateCipher_Aes_Gcm(TlsCryptoParameters cryptoParams, int cipherKeySize, int macSize) {
		BcTlsAeadCipherImpl encrypt = new BcTlsAeadCipherImpl(CreateAEADBlockCipher_AES_GCM(), true);
		BcTlsAeadCipherImpl decrypt = new BcTlsAeadCipherImpl(CreateAEADBlockCipher_AES_GCM(), false);
		return new TlsAeadCipher(cryptoParams, encrypt, decrypt, cipherKeySize, macSize, TlsAeadCipher.AEAD_GCM, null, new BcTlsAesRecordNumberMask(CreateAesEngine()), new BcTlsAesRecordNumberMask(CreateAesEngine()));
	}

	protected virtual TlsAeadCipher CreateCipher_Aria_Gcm(TlsCryptoParameters cryptoParams, int cipherKeySize, int macSize) {
		BcTlsAeadCipherImpl encrypt = new BcTlsAeadCipherImpl(CreateAEADBlockCipher_ARIA_GCM(), true);
		BcTlsAeadCipherImpl decrypt = new BcTlsAeadCipherImpl(CreateAEADBlockCipher_ARIA_GCM(), false);
		return new TlsAeadCipher(cryptoParams, encrypt, decrypt, cipherKeySize, macSize, TlsAeadCipher.AEAD_GCM, null);
	}

	protected virtual TlsAeadCipher CreateCipher_Camellia_Gcm(TlsCryptoParameters cryptoParams, int cipherKeySize, int macSize) {
		BcTlsAeadCipherImpl encrypt = new BcTlsAeadCipherImpl(CreateAEADBlockCipher_Camellia_GCM(), true);
		BcTlsAeadCipherImpl decrypt = new BcTlsAeadCipherImpl(CreateAEADBlockCipher_Camellia_GCM(), false);
		return new TlsAeadCipher(cryptoParams, encrypt, decrypt, cipherKeySize, macSize, TlsAeadCipher.AEAD_GCM, null);
	}

	protected virtual TlsCipher CreateCipher_Cbc(TlsCryptoParameters cryptoParams, int encryptionAlgorithm, int cipherKeySize, int macAlgorithm) {
		BcTlsBlockCipherImpl encrypt = new BcTlsBlockCipherImpl(CreateCbcBlockCipher(encryptionAlgorithm), true);
		BcTlsBlockCipherImpl decrypt = new BcTlsBlockCipherImpl(CreateCbcBlockCipher(encryptionAlgorithm), false);
		TlsHmac clientMAC = CreateMac(cryptoParams, macAlgorithm);
		TlsHmac serverMAC = CreateMac(cryptoParams, macAlgorithm);
		return new TlsBlockCipher(cryptoParams, encrypt, decrypt, clientMAC, serverMAC, cipherKeySize);
	}

	// TODO[dtls13] RFC 9147 defines no record number mask for SM4, so these suites must be excluded
	// from DTLS 1.3 suite selection.
	protected virtual TlsAeadCipher CreateCipher_SM4_Ccm(TlsCryptoParameters cryptoParams) {
		BcTlsAeadCipherImpl encrypt = new BcTlsAeadCipherImpl(CreateAEADBlockCipher_SM4_CCM(), true);
		BcTlsAeadCipherImpl decrypt = new BcTlsAeadCipherImpl(CreateAEADBlockCipher_SM4_CCM(), false);
		return new TlsAeadCipher(cryptoParams, encrypt, decrypt, 16, 16, TlsAeadCipher.AEAD_CCM, null);
	}

	// TODO[dtls13] RFC 9147 defines no record number mask for SM4, so these suites must be excluded
	// from DTLS 1.3 suite selection.
	protected virtual TlsAeadCipher CreateCipher_SM4_Gcm(TlsCryptoParameters cryptoParams) {
		BcTlsAeadCipherImpl encrypt = new BcTlsAeadCipherImpl(CreateAEADBlockCipher_SM4_GCM(), true);
		BcTlsAeadCipherImpl decrypt = new BcTlsAeadCipherImpl(CreateAEADBlockCipher_SM4_GCM(), false);
		return new TlsAeadCipher(cryptoParams, encrypt, decrypt, 16, 16, TlsAeadCipher.AEAD_GCM, null);
	}

	protected virtual Tls13NullCipher Create13NullCipher(TlsCryptoParameters cryptoParams, int macAlgorithm) {
		return new Tls13NullCipher(cryptoParams, CreateHmac(macAlgorithm), CreateHmac(macAlgorithm));
	}

	protected virtual TlsNullCipher CreateNullCipher(TlsCryptoParameters cryptoParams, int macAlgorithm) {
		return new TlsNullCipher(cryptoParams, CreateMac(cryptoParams, macAlgorithm), CreateMac(cryptoParams, macAlgorithm));
	}

	protected virtual IBlockCipher CreateAesEngine() {
		return AesEngine.NewInstance();
	}

	protected virtual IBlockCipher CreateAriaEngine() {
		return new AriaEngine();
	}

	protected virtual IBlockCipher CreateCamelliaEngine() {
		return new CamelliaEngine();
	}

	protected virtual IBlockCipher CreateDesEdeEngine() {
		return new DesEdeEngine();
	}

	protected virtual IBlockCipher CreateSeedEngine() {
		return new SeedEngine();
	}

	protected virtual IBlockCipher CreateSM4Engine() {
		return new SM4Engine();
	}

	protected virtual global::Org.BouncyCastle.Crypto.Modes.CcmBlockCipher CreateCcmMode(IBlockCipher engine) {
		return (global::Org.BouncyCastle.Crypto.Modes.CcmBlockCipher)(CcmBlockCipher.NewInstance(engine));
	}

	protected virtual IAeadBlockCipher CreateGcmMode(IBlockCipher engine) {
		// TODO Consider allowing custom configuration of multiplier
		return GcmBlockCipher.NewInstance(engine);
	}

	protected virtual IAeadBlockCipher CreateAEADBlockCipher_AES_CCM() {
		return CreateCcmMode(CreateAesEngine());
	}

	protected virtual IAeadBlockCipher CreateAEADBlockCipher_AES_GCM() {
		return CreateGcmMode(CreateAesEngine());
	}

	protected virtual IAeadBlockCipher CreateAEADBlockCipher_ARIA_GCM() {
		return CreateGcmMode(CreateAriaEngine());
	}

	protected virtual IAeadBlockCipher CreateAEADBlockCipher_Camellia_GCM() {
		return CreateGcmMode(CreateCamelliaEngine());
	}

	protected virtual IAeadBlockCipher CreateAEADBlockCipher_SM4_CCM() {
		return CreateCcmMode(CreateSM4Engine());
	}

	protected virtual IAeadBlockCipher CreateAEADBlockCipher_SM4_GCM() {
		return CreateGcmMode(CreateSM4Engine());
	}

	public override TlsHmac CreateHmac(int macAlgorithm) {
		switch (macAlgorithm) {
		case MacAlgorithm.hmac_md5:
		case MacAlgorithm.hmac_sha1:
		case MacAlgorithm.hmac_sha256:
		case MacAlgorithm.hmac_sha384:
		case MacAlgorithm.hmac_sha512:
			return CreateHmacForHash(TlsCryptoUtilities.GetHashForHmac(macAlgorithm));
		default:
			throw new System.ArgumentException("invalid MACAlgorithm: " + macAlgorithm);
		}
	}

	public override TlsHmac CreateHmacForHash(int cryptoHashAlgorithm) {
		return new BcTlsHmac(new HMac(CreateDigest(cryptoHashAlgorithm)));
	}

	protected virtual TlsHmac CreateHmac_Ssl(int macAlgorithm) {
		switch (macAlgorithm) {
		case MacAlgorithm.hmac_md5:
			return new BcSsl3Hmac(CreateDigest(CryptoHashAlgorithm.md5));
		case MacAlgorithm.hmac_sha1:
			return new BcSsl3Hmac(CreateDigest(CryptoHashAlgorithm.sha1));
		case MacAlgorithm.hmac_sha256:
			return new BcSsl3Hmac(CreateDigest(CryptoHashAlgorithm.sha256));
		case MacAlgorithm.hmac_sha384:
			return new BcSsl3Hmac(CreateDigest(CryptoHashAlgorithm.sha384));
		case MacAlgorithm.hmac_sha512:
			return new BcSsl3Hmac(CreateDigest(CryptoHashAlgorithm.sha512));
		default:
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	protected virtual TlsHmac CreateMac(TlsCryptoParameters cryptoParams, int macAlgorithm) {
		if (TlsImplUtilities.IsSsl(cryptoParams)) {
			return CreateHmac_Ssl(macAlgorithm);
		}
		else {
			return CreateHmac(macAlgorithm);
		}
	}

	public override TlsSrp6Client CreateSrp6Client(TlsSrpConfig srpConfig) {
		BigInteger[] ng = srpConfig.GetExplicitNG();
		Srp6GroupParameters srpGroup = new Srp6GroupParameters(ng[0], ng[1]);
		Srp6Client srp6Client = new Srp6Client();
		srp6Client.Init(srpGroup, CreateDigest(CryptoHashAlgorithm.sha1), SecureRandom);
		return new BcTlsSrp6Client(srp6Client);
	}

	public override TlsSrp6Server CreateSrp6Server(TlsSrpConfig srpConfig, BigInteger srpVerifier) {
		BigInteger[] ng = srpConfig.GetExplicitNG();
		Srp6GroupParameters srpGroup = new Srp6GroupParameters(ng[0], ng[1]);
		Srp6Server srp6Server = new Srp6Server();
		srp6Server.Init(srpGroup, srpVerifier, CreateDigest(CryptoHashAlgorithm.sha1), SecureRandom);
		return new BcTlsSrp6Server(srp6Server);
	}

	public override TlsSrp6VerifierGenerator CreateSrp6VerifierGenerator(TlsSrpConfig srpConfig) {
		BigInteger[] ng = srpConfig.GetExplicitNG();
		Srp6VerifierGenerator srp6VerifierGenerator = new Srp6VerifierGenerator();
		srp6VerifierGenerator.Init(ng[0], ng[1], CreateDigest(CryptoHashAlgorithm.sha1));
		return new BcTlsSrp6VerifierGenerator(srp6VerifierGenerator);
	}

	public override TlsSecret HkdfInit(int cryptoHashAlgorithm) {
		return AdoptLocalSecret(new byte[TlsCryptoUtilities.GetHashOutputSize(cryptoHashAlgorithm)]);
	}
}

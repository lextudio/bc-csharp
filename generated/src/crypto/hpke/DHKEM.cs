namespace Org.BouncyCastle.Crypto.Hpke;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using CustomNamedCurves = Org.BouncyCastle.Crypto.EC.CustomNamedCurves;
using ECDhcRawAgreement = Org.BouncyCastle.Crypto.Agreement.ECDhcRawAgreement;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.ECKeyGenerationParameters;
using ECKeyPairGenerator = Org.BouncyCastle.Crypto.Generators.ECKeyPairGenerator;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using IRawAgreement = Org.BouncyCastle.Crypto.IRawAgreement;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Strings = Org.BouncyCastle.Utilities.Strings;
using WNafUtilities = Org.BouncyCastle.Math.EC.Multiplier.WNafUtilities;
using X25519 = Org.BouncyCastle.Math.EC.Rfc7748.X25519;
using X25519Agreement = Org.BouncyCastle.Crypto.Agreement.X25519Agreement;
using X25519KeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.X25519KeyGenerationParameters;
using X25519KeyPairGenerator = Org.BouncyCastle.Crypto.Generators.X25519KeyPairGenerator;
using X25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PrivateKeyParameters;
using X25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PublicKeyParameters;
using X448 = Org.BouncyCastle.Math.EC.Rfc7748.X448;
using X448Agreement = Org.BouncyCastle.Crypto.Agreement.X448Agreement;
using X448KeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.X448KeyGenerationParameters;
using X448KeyPairGenerator = Org.BouncyCastle.Crypto.Generators.X448KeyPairGenerator;
using X448PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.X448PrivateKeyParameters;
using X448PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X448PublicKeyParameters;

/// <summary>
/// The Diffie-Hellman-based KEMs registered by RFC 9180 &amp;sect;7.1: DHKEM(P-256, HKDF-SHA256),
/// DHKEM(P-384, HKDF-SHA384), DHKEM(P-521, HKDF-SHA512), DHKEM(X25519, HKDF-SHA256),
/// DHKEM(X448, HKDF-SHA512). Concrete <see cref="Kem"/> subclass selected by the <c>kemId</c>
/// passed to the <see cref="Hpke"/> constructor.
/// </summary>
internal partial class Dhkem : Kem {
	private IAsymmetricCipherKeyPairGenerator kpGen;

	private IRawAgreement rawAgreement;

	// kem ids
	private readonly short kemId;

	private Hkdf hkdf;

	private byte bitmask;

	private int Nsk;

	private int Nsecret;

	private int Nenc;

	internal ECDomainParameters domainParams;

	protected internal Dhkem(short kemid) {
		this.kemId = kemid;
		switch (kemid) {
		case Hpke.kem_P256_SHA256:
			this.hkdf = new Hkdf(Hpke.kdf_HKDF_SHA256);
			domainParams = GetDomainParameters("P-256");
			rawAgreement = new ECDhcRawAgreement();
			bitmask = unchecked((byte)(0xff));
			Nsk = 32;
			Nsecret = 32;
			Nenc = 65;
			this.kpGen = new ECKeyPairGenerator();
			this.kpGen.Init(new ECKeyGenerationParameters(domainParams, GetSecureRandom()));
			break;
		case Hpke.kem_P384_SHA384:
			this.hkdf = new Hkdf(Hpke.kdf_HKDF_SHA384);
			domainParams = GetDomainParameters("P-384");
			rawAgreement = new ECDhcRawAgreement();
			bitmask = unchecked((byte)(0xff));
			Nsk = 48;
			Nsecret = 48;
			Nenc = 97;
			this.kpGen = new ECKeyPairGenerator();
			this.kpGen.Init(new ECKeyGenerationParameters(domainParams, GetSecureRandom()));
			break;
		case Hpke.kem_P521_SHA512:
			this.hkdf = new Hkdf(Hpke.kdf_HKDF_SHA512);
			domainParams = GetDomainParameters("P-521");
			rawAgreement = new ECDhcRawAgreement();
			bitmask = 0x01;
			Nsk = 66;
			Nsecret = 64;
			Nenc = 133;
			this.kpGen = new ECKeyPairGenerator();
			this.kpGen.Init(new ECKeyGenerationParameters(domainParams, GetSecureRandom()));
			break;
		case Hpke.kem_X25519_SHA256:
			this.hkdf = new Hkdf(Hpke.kdf_HKDF_SHA256);
			rawAgreement = new X25519Agreement();
			Nsecret = 32;
			Nsk = 32;
			Nenc = 32;
			this.kpGen = new X25519KeyPairGenerator();
			this.kpGen.Init(new X25519KeyGenerationParameters(GetSecureRandom()));
			break;
		case Hpke.kem_X448_SHA512:
			this.hkdf = new Hkdf(Hpke.kdf_HKDF_SHA512);
			rawAgreement = new X448Agreement();
			Nsecret = 64;
			Nsk = 56;
			Nenc = 56;
			this.kpGen = new X448KeyPairGenerator();
			this.kpGen.Init(new X448KeyGenerationParameters(GetSecureRandom()));
			break;
		default:
			throw new System.ArgumentException("invalid kem id");
		}
	}

	public override byte[] SerializePublicKey(AsymmetricKeyParameter key) {
		switch (kemId) {
		case Hpke.kem_P256_SHA256:
		case Hpke.kem_P384_SHA384:
		case Hpke.kem_P521_SHA512:
			/*
			 * RFC 9180 7.1.1. For P-256, P-384, and P-521, the SerializePublicKey() function of the KEM performs
			 * the uncompressed Elliptic-Curve-Point-to-Octet-String conversion according to [SECG].
			 */
			return ((ECPublicKeyParameters)key).Q.GetEncoded(false);
		case Hpke.kem_X448_SHA512:
			return ((X448PublicKeyParameters)key).GetEncoded();
		case Hpke.kem_X25519_SHA256:
			return ((X25519PublicKeyParameters)key).GetEncoded();
		default:
			throw new System.InvalidOperationException("invalid kem id");
		}
	}

	public override byte[] SerializePrivateKey(AsymmetricKeyParameter key) {
		switch (kemId) {
		case Hpke.kem_P256_SHA256:
		case Hpke.kem_P384_SHA384:
		case Hpke.kem_P521_SHA512:
			{
				/*
				 * RFC 9180 7.1.2. For P-256, P-384, and P-521, the SerializePrivateKey() function of the KEM
				 * performs the Field-Element-to-Octet-String conversion according to [SECG].
				 */
				return BigIntegers.AsUnsignedByteArray(Nsk, ((ECPrivateKeyParameters)key).D);
			}
		case Hpke.kem_X448_SHA512:
			{
				/*
				 * RFC 9180 7.1.2. For [..] X448 [..]. The SerializePrivateKey() function MUST clamp its output
				 * [..].
				 *
				 * NOTE: Our X448 implementation clamps generated keys, but de-serialized keys are preserved as is
				 * (clamping applied only during usage).
				 */
				byte[] encoded = ((X448PrivateKeyParameters)key).GetEncoded();
				X448.ClampPrivateKey(encoded);
				return encoded;
			}
		case Hpke.kem_X25519_SHA256:
			{
				/*
				 * RFC 9180 7.1.2. For X25519 [..]. The SerializePrivateKey() function MUST clamp its output [..].
				 *
				 * NOTE: Our X25519 implementation clamps generated keys, but de-serialized keys are preserved as
				 * is (clamping applied only during usage).
				 */
				byte[] encoded = ((X25519PrivateKeyParameters)key).GetEncoded();
				X25519.ClampPrivateKey(encoded);
				return encoded;
			}
		default:
			throw new System.InvalidOperationException("invalid kem id");
		}
	}

	public override AsymmetricKeyParameter DeserializePublicKey(byte[] pkEncoded) {
		if (pkEncoded == null) {
			throw new System.ArgumentNullException(null, "'pkEncoded' cannot be null");
		}
		if (pkEncoded.Length != Nenc) {
			throw new System.ArgumentException("'pkEncoded' has invalid length");
		}
		switch (kemId) {
		case Hpke.kem_P256_SHA256:
		case Hpke.kem_P384_SHA384:
		case Hpke.kem_P521_SHA512:
			/*
			 * RFC 9180 7.1.1. For P-256, P-384, and P-521 [..]. DeserializePublicKey() performs the
			 * uncompressed Octet-String-to-Elliptic-Curve-Point conversion.
			 */
			if (pkEncoded[0] != 0x04) {
				throw new System.ArgumentException("'pkEncoded' has invalid format");
			}
			ECPoint G = domainParams.Curve.DecodePoint(pkEncoded);
			return new ECPublicKeyParameters(G, domainParams);
		case Hpke.kem_X448_SHA512:
			return new X448PublicKeyParameters(pkEncoded);
		case Hpke.kem_X25519_SHA256:
			return new X25519PublicKeyParameters(pkEncoded);
		default:
			throw new System.InvalidOperationException("invalid kem id");
		}
	}

	public override AsymmetricCipherKeyPair DeserializePrivateKey(byte[] skEncoded, byte[] pkEncoded) {
		if (skEncoded == null) {
			throw new System.ArgumentNullException(null, "'skEncoded' cannot be null");
		}
		if (skEncoded.Length != Nsk) {
			throw new System.ArgumentException("'skEncoded' has invalid length");
		}
		AsymmetricKeyParameter pubParam = null;
		if (pkEncoded != null) {
			pubParam = DeserializePublicKey(pkEncoded);
		}
		switch (kemId) {
		case Hpke.kem_P256_SHA256:
		case Hpke.kem_P384_SHA384:
		case Hpke.kem_P521_SHA512:
			/*
			 * RFC 9180 7.1.2. For P-256, P-384, and P-521 [..]. DeserializePrivateKey() performs the Octet-
			 * String-to-Field-Element conversion according to [SECG].
			 */
			BigInteger d = new BigInteger(1, skEncoded);
			ECPrivateKeyParameters ec = new ECPrivateKeyParameters(d, domainParams);
			if (pubParam == null) {
				ECPoint Q = (new FixedPointCombMultiplier()).Multiply(domainParams.G, ((ECPrivateKeyParameters)ec).D);
				pubParam = new ECPublicKeyParameters(Q, domainParams);
			}
			return new AsymmetricCipherKeyPair(pubParam, ec);
		case Hpke.kem_X448_SHA512:
			X448PrivateKeyParameters x448 = new X448PrivateKeyParameters(skEncoded);
			if (pubParam == null) {
				pubParam = x448.GeneratePublicKey();
			}
			return new AsymmetricCipherKeyPair(pubParam, x448);
		case Hpke.kem_X25519_SHA256:
			X25519PrivateKeyParameters x25519 = new X25519PrivateKeyParameters(skEncoded);
			if (pubParam == null) {
				pubParam = x25519.GeneratePublicKey();
			}
			return new AsymmetricCipherKeyPair(pubParam, x25519);
		default:
			throw new System.InvalidOperationException("invalid kem id");
		}
	}

	internal override int GetEncryptionSize() {
		return Nenc;
	}

	private bool ValidateSk(BigInteger d) {
		BigInteger n = domainParams.N;
		int nBitLength = n.BitLength();
		int minWeight = nBitLength >>> 2;
		if (d.CompareTo(BigInteger.ValueOf(1)) < 0 || (d.CompareTo(n) >= 0)) {
			return false;
		}
		if (WNafUtilities.GetNafWeight(d) < minWeight) {
			return false;
		}
		return true;
	}

	public override AsymmetricCipherKeyPair GeneratePrivateKey() {
		return kpGen.GenerateKeyPair();
		// todo: can be replaced with deriveKeyPair(random)
	}

	public override AsymmetricCipherKeyPair DeriveKeyPair(byte[] ikm) {
		//        if (ikm.length < Nsk)
		//        {
		//            throw new IllegalArgumentException("input keying material should have length at least " + Nsk + " bytes");
		//        }
		byte[] suiteID = Arrays.Concatenate(Strings.ToByteArray("KEM"), Pack.ShortToBigEndian(kemId));
		switch (kemId) {
		case Hpke.kem_P256_SHA256:
		case Hpke.kem_P384_SHA384:
		case Hpke.kem_P521_SHA512:
			{
				byte[] dkp_prk = hkdf.LabeledExtract(null, suiteID, "dkp_prk", ikm);
				byte[] counterArray = new byte[1];
				for (int counter = 0; counter < 256; ++counter) {
					counterArray[0] = (byte)counter;
					byte[] bytes = hkdf.LabeledExpand(dkp_prk, suiteID, "candidate", counterArray, Nsk);
					bytes[0] = (byte)((sbyte)bytes[0] & (sbyte)bitmask);
					// generating keypair
					BigInteger d = new BigInteger(1, bytes);
					if (ValidateSk(d)) {
						ECPoint Q = (new FixedPointCombMultiplier()).Multiply(domainParams.G, d);
						ECPrivateKeyParameters sk = new ECPrivateKeyParameters(d, domainParams);
						ECPublicKeyParameters pk = new ECPublicKeyParameters(Q, domainParams);
						return new AsymmetricCipherKeyPair(pk, sk);
					}
				}
				throw new System.InvalidOperationException("DeriveKeyPairError");
			}
		case Hpke.kem_X448_SHA512:
			{
				byte[] dkp_prk = hkdf.LabeledExtract(null, suiteID, "dkp_prk", ikm);
				byte[] x448sk = hkdf.LabeledExpand(dkp_prk, suiteID, "sk", null, Nsk);
				X448PrivateKeyParameters x448params = new X448PrivateKeyParameters(x448sk);
				return new AsymmetricCipherKeyPair(x448params.GeneratePublicKey(), x448params);
			}
		case Hpke.kem_X25519_SHA256:
			{
				byte[] dkp_prk = hkdf.LabeledExtract(null, suiteID, "dkp_prk", ikm);
				byte[] skBytes = hkdf.LabeledExpand(dkp_prk, suiteID, "sk", null, Nsk);
				X25519PrivateKeyParameters sk = new X25519PrivateKeyParameters(skBytes);
				return new AsymmetricCipherKeyPair(sk.GeneratePublicKey(), sk);
			}
		default:
			throw new System.InvalidOperationException("invalid kem id");
		}
	}

	protected internal override byte[][] Encap(AsymmetricKeyParameter pkR) {
		return Encap(pkR, kpGen.GenerateKeyPair());
		// todo: can be replaced with deriveKeyPair(random)
	}

	protected internal override byte[][] Encap(AsymmetricKeyParameter pkR, AsymmetricCipherKeyPair kpE) {
		byte[][] output = new byte[2][];
		// DH
		byte[] secret = CalculateRawAgreement(rawAgreement, kpE.Private, pkR);
		byte[] enc = SerializePublicKey(kpE.Public);
		byte[] pkRm = SerializePublicKey(pkR);
		byte[] KEMContext = Arrays.Concatenate(enc, pkRm);
		byte[] sharedSecret = ExtractAndExpand(secret, KEMContext);
		output[0] = sharedSecret;
		output[1] = enc;
		return output;
	}

	protected internal override byte[] Decap(byte[] enc, AsymmetricCipherKeyPair kpR) {
		AsymmetricKeyParameter pkE = DeserializePublicKey(enc);
		// DH
		byte[] secret = CalculateRawAgreement(rawAgreement, kpR.Private, pkE);
		byte[] pkRm = SerializePublicKey(kpR.Public);
		byte[] KEMContext = Arrays.Concatenate(enc, pkRm);
		return ExtractAndExpand(secret, KEMContext);
	}

	protected internal override byte[][] AuthEncap(AsymmetricKeyParameter pkR, AsymmetricCipherKeyPair kpS) {
		byte[][] output = new byte[2][];
		AsymmetricCipherKeyPair kpE = kpGen.GenerateKeyPair();
		// todo: can be replaced with deriveKeyPair(random)
		// DH(skE, pkR)
		rawAgreement.Init(kpE.Private);
		int agreementSize = rawAgreement.AgreementSize;
		byte[] secret = new byte[agreementSize * 2];
		rawAgreement.CalculateAgreement(pkR, secret, 0);
		// DH(skS, pkR)
		rawAgreement.Init(kpS.Private);
		if (agreementSize != rawAgreement.AgreementSize) {
			throw new System.InvalidOperationException();
		}
		rawAgreement.CalculateAgreement(pkR, secret, agreementSize);
		byte[] enc = SerializePublicKey(kpE.Public);
		byte[] pkRm = SerializePublicKey(pkR);
		byte[] pkSm = SerializePublicKey(kpS.Public);
		byte[] KEMContext = Arrays.Concatenate(enc, pkRm, pkSm);
		byte[] sharedSecret = ExtractAndExpand(secret, KEMContext);
		output[0] = sharedSecret;
		output[1] = enc;
		return output;
	}

	protected internal override byte[] AuthDecap(byte[] enc, AsymmetricCipherKeyPair kpR, AsymmetricKeyParameter pkS) {
		AsymmetricKeyParameter pkE = DeserializePublicKey(enc);
		rawAgreement.Init(kpR.Private);
		int agreementSize = rawAgreement.AgreementSize;
		byte[] secret = new byte[agreementSize * 2];
		// DH(skR, pkE)
		rawAgreement.CalculateAgreement(pkE, secret, 0);
		// DH(skR, pkS)
		rawAgreement.CalculateAgreement(pkS, secret, agreementSize);
		byte[] pkRm = SerializePublicKey(kpR.Public);
		byte[] pkSm = SerializePublicKey(pkS);
		byte[] KEMContext = Arrays.Concatenate(enc, pkRm, pkSm);
		return ExtractAndExpand(secret, KEMContext);
	}

	private byte[] ExtractAndExpand(byte[] dh, byte[] kemContext) {
		byte[] suiteID = Arrays.Concatenate(Strings.ToByteArray("KEM"), Pack.ShortToBigEndian(kemId));
		byte[] eae_prk = hkdf.LabeledExtract(null, suiteID, "eae_prk", dh);
		return hkdf.LabeledExpand(eae_prk, suiteID, "shared_secret", kemContext, Nsecret);
	}

	private static byte[] CalculateRawAgreement(IRawAgreement rawAgreement, AsymmetricKeyParameter privateKey, AsymmetricKeyParameter publicKey) {
		rawAgreement.Init(privateKey);
		byte[] z = new byte[rawAgreement.AgreementSize];
		rawAgreement.CalculateAgreement(publicKey, z, 0);
		return z;
	}

	private static ECDomainParameters GetDomainParameters(string curveName) {
		return new ECDomainParameters(CustomNamedCurves.GetByName(curveName));
	}

	private static SecureRandom GetSecureRandom() {
		return CryptoServicesRegistrar.SecureRandom;
	}
}

namespace Org.BouncyCastle.Crypto.Hpke;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using FixedSecureRandom = Org.BouncyCastle.Crypto.Prng.FixedSecureRandom;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using XWingKemExtractor = Org.BouncyCastle.Pqc.Crypto.Xwing.XWingKemExtractor;
using XWingKemGenerator = Org.BouncyCastle.Pqc.Crypto.Xwing.XWingKemGenerator;
using XWingKeyGenerationParameters = Org.BouncyCastle.Pqc.Crypto.Xwing.XWingKeyGenerationParameters;
using XWingKeyPairGenerator = Org.BouncyCastle.Pqc.Crypto.Xwing.XWingKeyPairGenerator;
using XWingPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Xwing.XWingPrivateKeyParameters;
using XWingPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Xwing.XWingPublicKeyParameters;

/// <summary>X-Wing (X25519 / ML-KEM-768 hybrid) as an HPKE KEM per draft-connolly-cfrg-xwing-kem.</summary>
/// <seealso href="https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/"/>
/// <remarks>
/// The private key wire format is the 32-byte X-Wing seed; <c>DeriveKeyPair</c>
/// derives that seed as the SHAKE256 LabeledDerive of the ikm with the label "DeriveKeyPair",
/// as draft-ietf-hpke-pq sec. 4 specifies for the hybrid KEMs (where X-Wing is MLKEM768-X25519,
/// KEM id 0x647a). X-Wing is not an authenticated KEM, so the auth and auth_psk modes are not
/// supported.
/// </remarks>
internal partial class XWingKem : Kem {
	private const int Nsk = 32;

	private const int Npk = 1216;

	private const int Nenc = 1120;

	// Encapsulation randomness: 32 bytes for ML-KEM-768, 32 bytes for the ephemeral X25519 key.
	private const int Neseed = 64;

	internal XWingKem() {
	}

	public override AsymmetricCipherKeyPair GeneratePrivateKey() {
		XWingKeyPairGenerator kpGen = new XWingKeyPairGenerator();
		kpGen.Init(new XWingKeyGenerationParameters(CryptoServicesRegistrar.SecureRandom));
		return kpGen.GenerateKeyPair();
	}

	public override AsymmetricCipherKeyPair DeriveKeyPair(byte[] ikm) {
		/*
		 * draft-ietf-hpke-pq sec. 4: seed = SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32),
		 * with an ikm that SHOULD be at least 32 octets.
		 */
		if (ikm == null) {
			throw new System.ArgumentNullException(null, "'ikm' cannot be null");
		}
		if (ikm.Length < Nsk) {
			throw new System.ArgumentException("'ikm' must be at least " + Nsk + " bytes");
		}
		return KeyPairFromSeed(Kem.LabeledDeriveSHAKE256(Hpke.kem_X_WING, ikm, "DeriveKeyPair", null, Nsk));
	}

	protected internal override byte[][] Encap(AsymmetricKeyParameter recipientPublicKey) {
		return Encap(recipientPublicKey, new XWingKemGenerator(CryptoServicesRegistrar.SecureRandom));
	}

	protected internal override byte[][] Encap(AsymmetricKeyParameter pkR, AsymmetricCipherKeyPair kpE) {
		throw new System.NotSupportedException("X-Wing encapsulation does not use an ephemeral key pair; use Encap(pkR, eseed) for deterministic encapsulation");
	}

	internal override byte[][] Encap(AsymmetricKeyParameter pkR, byte[] ier) {
		if (ier == null || ier.Length != Neseed) {
			throw new System.ArgumentException("'ier' must be " + Neseed + " bytes");
		}
		return Encap(pkR, new XWingKemGenerator(new FixedSecureRandom(ier)));
	}

	private byte[][] Encap(AsymmetricKeyParameter pkR, XWingKemGenerator generator) {
		ISecretWithEncapsulation secEnc = generator.GenerateEncapsulated((XWingPublicKeyParameters)pkR);
		byte[][] output = new byte[2][];
		output[0] = secEnc.Secret;
		output[1] = secEnc.Encapsulation;
		return output;
	}

	protected internal override byte[][] AuthEncap(AsymmetricKeyParameter pkR, AsymmetricCipherKeyPair kpS) {
		throw new System.NotSupportedException("X-Wing is not an authenticated KEM");
	}

	protected internal override byte[] Decap(byte[] encapsulatedKey, AsymmetricCipherKeyPair recipientKeyPair) {
		if (encapsulatedKey == null) {
			throw new System.ArgumentNullException(null, "'encapsulatedKey' cannot be null");
		}
		if (encapsulatedKey.Length != Nenc) {
			throw new System.ArgumentException("'encapsulatedKey' has invalid length");
		}
		XWingKemExtractor extractor = new XWingKemExtractor((XWingPrivateKeyParameters)recipientKeyPair.Private);
		return extractor.ExtractSecret(encapsulatedKey);
	}

	protected internal override byte[] AuthDecap(byte[] enc, AsymmetricCipherKeyPair kpR, AsymmetricKeyParameter pkS) {
		throw new System.NotSupportedException("X-Wing is not an authenticated KEM");
	}

	public override byte[] SerializePublicKey(AsymmetricKeyParameter publicKey) {
		return ((XWingPublicKeyParameters)publicKey).GetEncoded();
	}

	public override byte[] SerializePrivateKey(AsymmetricKeyParameter key) {
		return ((XWingPrivateKeyParameters)key).GetSeed();
	}

	public override AsymmetricKeyParameter DeserializePublicKey(byte[] encodedPublicKey) {
		if (encodedPublicKey == null) {
			throw new System.ArgumentNullException(null, "'pkEncoded' cannot be null");
		}
		if (encodedPublicKey.Length != Npk) {
			throw new System.ArgumentException("'pkEncoded' has invalid length");
		}
		return new XWingPublicKeyParameters(encodedPublicKey);
	}

	public override AsymmetricCipherKeyPair DeserializePrivateKey(byte[] skEncoded, byte[] pkEncoded) {
		if (skEncoded == null) {
			throw new System.ArgumentNullException(null, "'skEncoded' cannot be null");
		}
		if (skEncoded.Length != Nsk) {
			throw new System.ArgumentException("'skEncoded' has invalid length");
		}
		AsymmetricCipherKeyPair kp = KeyPairFromSeed(Arrays.Clone(skEncoded));
		if (pkEncoded != null && !Arrays.AreEqual(pkEncoded, SerializePublicKey(kp.Public))) {
			throw new System.ArgumentException("'pkEncoded' does not match private key");
		}
		return kp;
	}

	internal override int GetEncryptionSize() {
		return Nenc;
	}

	private AsymmetricCipherKeyPair KeyPairFromSeed(byte[] seed) {
		XWingKeyPairGenerator kpGen = new XWingKeyPairGenerator();
		kpGen.Init(new XWingKeyGenerationParameters(new FixedSecureRandom(seed)));
		return kpGen.GenerateKeyPair();
	}
}

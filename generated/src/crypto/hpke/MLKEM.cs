namespace Org.BouncyCastle.Crypto.Hpke;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using MLKemExtractor = Org.BouncyCastle.Crypto.Kems.MLKemExtractor;
using MLKemGenerator = Org.BouncyCastle.Crypto.Kems.MLKemGenerator;
using MLKemKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.MLKemKeyGenerationParameters;
using MLKemKeyPairGenerator = Org.BouncyCastle.Crypto.Generators.MLKemKeyPairGenerator;
using MLKemParameters = Org.BouncyCastle.Crypto.Parameters.MLKemParameters;
using MLKemPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters;
using MLKemPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPublicKeyParameters;

/*
 * ML-KEM as an HPKE KEM per draft-ietf-hpke-pq (which replaced draft-connolly-cfrg-hpke-mlkem).
 * <p>
 * The private key wire format is the 64-byte seed {@code (d, z)} of FIPS 203;
 * {@code DeriveKeyPair} derives that seed as the SHAKE256 LabeledDerive of the ikm with the
 * label "DeriveKeyPair" (draft-ietf-hpke-pq sec. 3), so any ikm length is accepted. ML-KEM is
 * not an authenticated KEM, so the auth and auth_psk modes are not supported.
 *
 * @see <a href="https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/">Post-Quantum and Post-Quantum/Traditional Hybrid Algorithms for HPKE</a>
 */
internal partial class MLKem : Kem {
	private readonly short kemId;

	private readonly MLKemParameters parameters;

	private readonly int Nenc;

	private readonly int Npk;

	private const int Nsk = 64;

	internal MLKem(short kemid) {
		this.kemId = kemid;
		switch (kemid) {
		case Hpke.kem_ML_KEM_512:
			parameters = MLKemParameters.ml_kem_512;
			Nenc = 768;
			Npk = 800;
			break;
		case Hpke.kem_ML_KEM_768:
			parameters = MLKemParameters.ml_kem_768;
			Nenc = 1088;
			Npk = 1184;
			break;
		case Hpke.kem_ML_KEM_1024:
			parameters = MLKemParameters.ml_kem_1024;
			Nenc = 1568;
			Npk = 1568;
			break;
		default:
			throw new System.ArgumentException("invalid kem id");
		}
	}

	public override AsymmetricCipherKeyPair GeneratePrivateKey() {
		MLKemKeyPairGenerator kpGen = new MLKemKeyPairGenerator();
		kpGen.Init(new MLKemKeyGenerationParameters(CryptoServicesRegistrar.GetSecureRandom(), parameters));
		return kpGen.GenerateKeyPair();
	}

	public override AsymmetricCipherKeyPair DeriveKeyPair(byte[] ikm) {
		/*
		 * draft-ietf-hpke-pq sec. 3: dk = SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 64), then
		 * ML-KEM.KeyGen_internal(dk[0:32], dk[32:64]).
		 */
		if (ikm == null) {
			throw new System.ArgumentNullException(null, "'ikm' cannot be null");
		}
		byte[] seed = Kem.LabeledDeriveSHAKE256(kemId, ikm, "DeriveKeyPair", null, Nsk);
		MLKemPrivateKeyParameters sk = new MLKemPrivateKeyParameters(parameters, seed);
		return new AsymmetricCipherKeyPair(sk.GetPublicKey(), sk);
	}

	protected internal override byte[][] Encap(AsymmetricKeyParameter recipientPublicKey) {
		MLKemGenerator generator = new MLKemGenerator(CryptoServicesRegistrar.GetSecureRandom());
		ISecretWithEncapsulation secEnc = generator.GenerateEncapsulated(CheckPublicKey(recipientPublicKey));
		byte[][] output = new byte[2][];
		output[0] = secEnc.GetSecret();
		output[1] = secEnc.GetEncapsulation();
		return output;
	}

	protected internal override byte[][] Encap(AsymmetricKeyParameter pkR, AsymmetricCipherKeyPair kpE) {
		throw new System.NotSupportedException("ML-KEM encapsulation does not use an ephemeral key pair; use Encap(pkR, ier) for deterministic encapsulation");
	}

	internal override byte[][] Encap(AsymmetricKeyParameter pkR, byte[] ier) {
		if (ier == null || ier.Length != 32) {
			throw new System.ArgumentException("'ier' must be 32 bytes");
		}
		ISecretWithEncapsulation secEnc = MLKemGenerator.InternalGenerateEncapsulated(CheckPublicKey(pkR), ier);
		byte[][] output = new byte[2][];
		output[0] = secEnc.GetSecret();
		output[1] = secEnc.GetEncapsulation();
		return output;
	}

	protected internal override byte[][] AuthEncap(AsymmetricKeyParameter pkR, AsymmetricCipherKeyPair kpS) {
		throw new System.NotSupportedException("ML-KEM is not an authenticated KEM");
	}

	protected internal override byte[] Decap(byte[] encapsulatedKey, AsymmetricCipherKeyPair recipientKeyPair) {
		MLKemExtractor extractor = new MLKemExtractor((MLKemPrivateKeyParameters)recipientKeyPair.Private);
		return extractor.ExtractSecret(encapsulatedKey);
	}

	protected internal override byte[] AuthDecap(byte[] enc, AsymmetricCipherKeyPair kpR, AsymmetricKeyParameter pkS) {
		throw new System.NotSupportedException("ML-KEM is not an authenticated KEM");
	}

	public override byte[] SerializePublicKey(AsymmetricKeyParameter publicKey) {
		return CheckPublicKey(publicKey).GetEncoded();
	}

	public override byte[] SerializePrivateKey(AsymmetricKeyParameter key) {
		byte[] seed = ((MLKemPrivateKeyParameters)key).GetSeed();
		if (seed == null) {
			throw new System.ArgumentException("private key does not carry the (d, z) seed");
		}
		return seed;
	}

	public override AsymmetricKeyParameter DeserializePublicKey(byte[] encodedPublicKey) {
		if (encodedPublicKey == null) {
			throw new System.ArgumentNullException(null, "'pkEncoded' cannot be null");
		}
		if (encodedPublicKey.Length != Npk) {
			throw new System.ArgumentException("'pkEncoded' has invalid length");
		}
		return new MLKemPublicKeyParameters(parameters, encodedPublicKey);
	}

	public override AsymmetricCipherKeyPair DeserializePrivateKey(byte[] skEncoded, byte[] pkEncoded) {
		if (skEncoded == null) {
			throw new System.ArgumentNullException(null, "'skEncoded' cannot be null");
		}
		if (skEncoded.Length != Nsk) {
			throw new System.ArgumentException("'skEncoded' has invalid length");
		}
		MLKemPublicKeyParameters pubParam = null;
		if (pkEncoded != null) {
			pubParam = (MLKemPublicKeyParameters)DeserializePublicKey(pkEncoded);
		}
		MLKemPrivateKeyParameters sk = new MLKemPrivateKeyParameters(parameters, skEncoded, pubParam);
		if (pubParam == null) {
			pubParam = sk.GetPublicKey();
		}
		return new AsymmetricCipherKeyPair(pubParam, sk);
	}

	internal override int GetEncryptionSize() {
		return Nenc;
	}

	private MLKemPublicKeyParameters CheckPublicKey(AsymmetricKeyParameter publicKey) {
		MLKemPublicKeyParameters pk = (MLKemPublicKeyParameters)publicKey;
		if (pk.Parameters != parameters) {
			throw new System.ArgumentException("public key parameters do not match KEM");
		}
		return pk;
	}
}

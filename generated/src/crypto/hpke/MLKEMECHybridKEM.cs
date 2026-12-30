namespace Org.BouncyCastle.Crypto.Hpke;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECDhcRawAgreement = Org.BouncyCastle.Crypto.Agreement.ECDhcRawAgreement;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECNamedDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECNamedDomainParameters;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using MLKemExtractor = Org.BouncyCastle.Crypto.Kems.MLKemExtractor;
using MLKemGenerator = Org.BouncyCastle.Crypto.Kems.MLKemGenerator;
using MLKemParameters = Org.BouncyCastle.Crypto.Parameters.MLKemParameters;
using MLKemPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters;
using MLKemPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPublicKeyParameters;
using SecObjectIdentifiers = Org.BouncyCastle.Asn1.Sec.SecObjectIdentifiers;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sha3Digest = Org.BouncyCastle.Crypto.Digests.Sha3Digest;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/*
 * The MLKEM768-P256 and MLKEM1024-P384 hybrid KEMs of draft-irtf-cfrg-concrete-hybrid-kems as HPKE
 * KEMs per draft-ietf-hpke-pq sec. 4.
 * <p>
 * Both are the CG framework of draft-irtf-cfrg-hybrid-kems: a 32-byte seed is expanded with SHAKE256
 * into the ML-KEM (d, z) seed and the group seed, the curve scalar is taken from the group seed by
 * rejection sampling, keys and ciphertexts are the ML-KEM value followed by the uncompressed curve
 * point, and the shared secret is SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label). The private key
 * wire format is the seed; {@code DeriveKeyPair} derives the seed as the SHAKE256 LabeledDerive of
 * the ikm with the label "DeriveKeyPair". Neither KEM is authenticated, so the auth and auth_psk
 * modes are not supported.
 *
 * @see <a href="https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/">Concrete Hybrid PQ/T Key Encapsulation Mechanisms</a>
 * @see <a href="https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/">Post-Quantum and Post-Quantum/Traditional Hybrid Algorithms for HPKE</a>
 */
internal partial class MlkemecHybridKem : Kem {
	private const int Nseed = 32;

	private const int Nss = 32;

	private const int NseedPQ = 64;

	private const int NrandomPQ = 32;

	private readonly short kemId;

	private readonly MLKemParameters pqParameters;

	private readonly ECDomainParameters domainParams;

	private readonly byte[] label;

	private readonly int NekPQ;

	private readonly int NctPQ;

	private readonly int Nelem;

	private readonly int Nscalar;

	private readonly int NseedT;

	internal MlkemecHybridKem(short kemId) {
		this.kemId = kemId;
		switch (kemId) {
		case Hpke.kem_MLKEM768_P256:
			pqParameters = MLKemParameters.ml_kem_768;
			domainParams = ECNamedDomainParameters.Lookup(SecObjectIdentifiers.SecP256r1);
			label = global::Org.BouncyCastle.Utilities.Strings.ToByteArray("MLKEM768-P256");
			NekPQ = 1184;
			NctPQ = 1088;
			Nelem = 65;
			Nscalar = 32;
			NseedT = 128;
			break;
		case Hpke.kem_MLKEM1024_P384:
			pqParameters = MLKemParameters.ml_kem_1024;
			domainParams = ECNamedDomainParameters.Lookup(SecObjectIdentifiers.SecP384r1);
			label = global::Org.BouncyCastle.Utilities.Strings.ToByteArray("MLKEM1024-P384");
			NekPQ = 1568;
			NctPQ = 1568;
			Nelem = 97;
			Nscalar = 48;
			NseedT = 48;
			break;
		default:
			throw new System.ArgumentException("invalid kem id");
		}
	}

	public override AsymmetricCipherKeyPair GeneratePrivateKey() {
		byte[] seed = new byte[Nseed];
		CryptoServicesRegistrar.GetSecureRandom().NextBytes(seed);
		return KeyPairFromSeed(seed);
	}

	public override AsymmetricCipherKeyPair DeriveKeyPair(byte[] ikm) {
		if (ikm == null) {
			throw new System.ArgumentNullException(null, "'ikm' cannot be null");
		}
		if (ikm.Length < Nseed) {
			throw new System.ArgumentException("'ikm' must be at least " + Nseed + " bytes");
		}
		return KeyPairFromSeed(Kem.LabeledDeriveSHAKE256(kemId, ikm, "DeriveKeyPair", null, Nseed));
	}

	protected internal override byte[][] Encap(AsymmetricKeyParameter recipientPublicKey) {
		SecureRandom random = CryptoServicesRegistrar.GetSecureRandom();
		byte[] randomness = new byte[NrandomPQ + NseedT];
		random.NextBytes(randomness);
		return Encap(recipientPublicKey, randomness);
	}

	protected internal override byte[][] Encap(AsymmetricKeyParameter pkR, AsymmetricCipherKeyPair kpE) {
		throw new System.NotSupportedException("hybrid KEM encapsulation does not use an ephemeral key pair; use Encap(pkR, randomness) for deterministic encapsulation");
	}

	internal override byte[][] Encap(AsymmetricKeyParameter pkR, byte[] ier) {
		if (ier == null || ier.Length != NrandomPQ + NseedT) {
			throw new System.ArgumentException("'ier' must be " + (NrandomPQ + NseedT) + " bytes");
		}
		byte[] ek = CheckPublicKey(pkR).GetEncoded();
		MLKemPublicKeyParameters ekPQ = new MLKemPublicKeyParameters(pqParameters, Arrays.CopyOfRange(ek, 0, NekPQ));
		byte[] ekT = Arrays.CopyOfRange(ek, NekPQ, ek.Length);
		ECPublicKeyParameters ekTKey = new ECPublicKeyParameters(domainParams.Curve.DecodePoint(ekT), domainParams);
		// the PQ component takes the first PQ.Nrandom bytes, the group the final Group.Nseed bytes
		ISecretWithEncapsulation pq = MLKemGenerator.InternalGenerateEncapsulated(ekPQ, Arrays.CopyOfRange(ier, 0, NrandomPQ));
		BigInteger skE = RandomScalar(Arrays.CopyOfRange(ier, NrandomPQ, ier.Length));
		ECPoint ctTPoint = domainParams.G.Multiply(skE).Normalize();
		byte[] ctT = ctTPoint.GetEncoded(false);
		byte[] ssT = ElementToSharedSecret(new ECPrivateKeyParameters(skE, domainParams), ekTKey);
		byte[][] output = new byte[2][];
		output[0] = Combine(pq.GetSecret(), ssT, ctT, ekT);
		output[1] = Arrays.Concatenate(pq.GetEncapsulation(), ctT);
		return output;
	}

	protected internal override byte[][] AuthEncap(AsymmetricKeyParameter pkR, AsymmetricCipherKeyPair kpS) {
		throw new System.NotSupportedException("hybrid KEM is not an authenticated KEM");
	}

	protected internal override byte[] Decap(byte[] encapsulatedKey, AsymmetricCipherKeyPair recipientKeyPair) {
		if (encapsulatedKey == null) {
			throw new System.ArgumentNullException(null, "'encapsulatedKey' cannot be null");
		}
		if (encapsulatedKey.Length != NctPQ + Nelem) {
			throw new System.ArgumentException("'encapsulatedKey' has invalid length");
		}
		HybridKemPrivateKeyParameters sk = (HybridKemPrivateKeyParameters)recipientKeyPair.Private;
		if (sk.GetKemId() != kemId) {
			throw new System.ArgumentException("private key does not match KEM");
		}
		byte[] ctPQ = Arrays.CopyOfRange(encapsulatedKey, 0, NctPQ);
		byte[] ctT = Arrays.CopyOfRange(encapsulatedKey, NctPQ, encapsulatedKey.Length);
		byte[] ssPQ = (new MLKemExtractor(sk.GetPQKey())).ExtractSecret(ctPQ);
		ECPublicKeyParameters ctTKey = new ECPublicKeyParameters(domainParams.Curve.DecodePoint(ctT), domainParams);
		byte[] ssT = ElementToSharedSecret(sk.GetTKey(), ctTKey);
		byte[] ek = sk.GetPublicKeyParameters().GetEncoded();
		byte[] ekT = Arrays.CopyOfRange(ek, NekPQ, ek.Length);
		return Combine(ssPQ, ssT, ctT, ekT);
	}

	protected internal override byte[] AuthDecap(byte[] enc, AsymmetricCipherKeyPair kpR, AsymmetricKeyParameter pkS) {
		throw new System.NotSupportedException("hybrid KEM is not an authenticated KEM");
	}

	public override byte[] SerializePublicKey(AsymmetricKeyParameter publicKey) {
		return CheckPublicKey(publicKey).GetEncoded();
	}

	public override byte[] SerializePrivateKey(AsymmetricKeyParameter key) {
		HybridKemPrivateKeyParameters sk = (HybridKemPrivateKeyParameters)key;
		if (sk.GetKemId() != kemId) {
			throw new System.ArgumentException("private key does not match KEM");
		}
		return sk.GetSeed();
	}

	public override AsymmetricKeyParameter DeserializePublicKey(byte[] encodedPublicKey) {
		if (encodedPublicKey == null) {
			throw new System.ArgumentNullException(null, "'pkEncoded' cannot be null");
		}
		if (encodedPublicKey.Length != NekPQ + Nelem) {
			throw new System.ArgumentException("'pkEncoded' has invalid length");
		}
		// validate both components: the ML-KEM modulus check and the point decoding (on-curve check)
		new MLKemPublicKeyParameters(pqParameters, Arrays.CopyOfRange(encodedPublicKey, 0, NekPQ));
		domainParams.Curve.DecodePoint(Arrays.CopyOfRange(encodedPublicKey, NekPQ, encodedPublicKey.Length));
		return new HybridKemPublicKeyParameters(kemId, encodedPublicKey);
	}

	public override AsymmetricCipherKeyPair DeserializePrivateKey(byte[] skEncoded, byte[] pkEncoded) {
		if (skEncoded == null) {
			throw new System.ArgumentNullException(null, "'skEncoded' cannot be null");
		}
		if (skEncoded.Length != Nseed) {
			throw new System.ArgumentException("'skEncoded' has invalid length");
		}
		AsymmetricCipherKeyPair kp = KeyPairFromSeed(skEncoded);
		if (pkEncoded != null && !Arrays.AreEqual(pkEncoded, SerializePublicKey(kp.Public))) {
			throw new System.ArgumentException("'pkEncoded' does not match private key");
		}
		return kp;
	}

	internal override int GetEncryptionSize() {
		return NctPQ + Nelem;
	}

	private AsymmetricCipherKeyPair KeyPairFromSeed(byte[] seed) {
		// expandDecapsKeyG: seed_full = SHAKE256(seed, KEM_PQ.Nseed + Group_T.Nseed), split (PQ, T)
		ShakeDigest shake = new ShakeDigest(256);
		shake.BlockUpdate(seed, 0, seed.Length);
		byte[] seedFull = new byte[NseedPQ + NseedT];
		shake.OutputFinal(seedFull, 0, seedFull.Length);
		MLKemPrivateKeyParameters dkPQ = new MLKemPrivateKeyParameters(pqParameters, Arrays.CopyOfRange(seedFull, 0, NseedPQ));
		BigInteger dkT = RandomScalar(Arrays.CopyOfRange(seedFull, NseedPQ, seedFull.Length));
		Arrays.Clear(seedFull);
		ECPoint ekT = domainParams.G.Multiply(dkT).Normalize();
		byte[] ek = Arrays.Concatenate(dkPQ.GetPublicKey().GetEncoded(), ekT.GetEncoded(false));
		HybridKemPublicKeyParameters pub = new HybridKemPublicKeyParameters(kemId, ek);
		HybridKemPrivateKeyParameters priv = new HybridKemPrivateKeyParameters(kemId, seed, dkPQ, new ECPrivateKeyParameters(dkT, domainParams), pub);
		return new AsymmetricCipherKeyPair(pub, priv);
	}

	/*
	 * RandomScalar of draft-irtf-cfrg-concrete-hybrid-kems sec. 3.1.1: read Nscalar-byte big-endian
	 * chunks of the seed until one is in [1, order - 1].
	 */
	private BigInteger RandomScalar(byte[] seed) {
		BigInteger n = domainParams.N;
		for (int start = 0; start + Nscalar <= seed.Length; start += Nscalar) {
			BigInteger sk = new BigInteger(1, Arrays.CopyOfRange(seed, start, start + Nscalar));
			if (sk.Signum() != 0 && sk.CompareTo(n) < 0) {
				return sk;
			}
		}
		throw new System.InvalidOperationException("rejection sampling failed");
	}

	// ElementToSharedSecret: the X coordinate of the Diffie-Hellman point as a field element octet string
	private byte[] ElementToSharedSecret(ECPrivateKeyParameters sk, ECPublicKeyParameters pk) {
		ECDhcRawAgreement agreement = new ECDhcRawAgreement();
		agreement.Init(sk);
		byte[] ss = new byte[agreement.AgreementSize];
		agreement.CalculateAgreement(pk, ss, 0);
		return ss;
	}

	// C2PRICombiner: SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label)
	private byte[] Combine(byte[] ssPQ, byte[] ssT, byte[] ctT, byte[] ekT) {
		Sha3Digest sha3 = new Sha3Digest(256);
		sha3.BlockUpdate(ssPQ, 0, ssPQ.Length);
		sha3.BlockUpdate(ssT, 0, ssT.Length);
		sha3.BlockUpdate(ctT, 0, ctT.Length);
		sha3.BlockUpdate(ekT, 0, ekT.Length);
		sha3.BlockUpdate(label, 0, label.Length);
		byte[] ss = new byte[Nss];
		sha3.DoFinal(ss, 0);
		Arrays.Clear(ssPQ);
		Arrays.Clear(ssT);
		return ss;
	}

	private HybridKemPublicKeyParameters CheckPublicKey(AsymmetricKeyParameter publicKey) {
		HybridKemPublicKeyParameters pk = (HybridKemPublicKeyParameters)publicKey;
		if (pk.GetKemId() != kemId) {
			throw new System.ArgumentException("public key does not match KEM");
		}
		return pk;
	}
}

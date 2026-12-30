namespace Org.BouncyCastle.Crypto.Hpke;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using MLKemPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters;

/*
 * Private (decapsulation) key of one of the ML-KEM / NIST curve hybrid KEMs of
 * draft-irtf-cfrg-concrete-hybrid-kems used with HPKE ({@link HPKE#kem_MLKEM768_P256},
 * {@link HPKE#kem_MLKEM1024_P384}). The key is a 32-byte seed, which is also its
 * serialized form; the ML-KEM and curve components are expanded from it.
 */
public partial class HybridKemPrivateKeyParameters : AsymmetricKeyParameter {
	private readonly short kemId;

	private readonly byte[] seed;

	private readonly MLKemPrivateKeyParameters pqKey;

	private readonly ECPrivateKeyParameters tKey;

	private readonly HybridKemPublicKeyParameters publicKey;

	internal HybridKemPrivateKeyParameters(short kemId, byte[] seed, MLKemPrivateKeyParameters pqKey, ECPrivateKeyParameters tKey, HybridKemPublicKeyParameters publicKey) : base(true) {
		this.kemId = kemId;
		this.seed = Arrays.Clone(seed);
		this.pqKey = pqKey;
		this.tKey = tKey;
		this.publicKey = publicKey;
	}

	public virtual short GetKemId() {
		return kemId;
	}

	/*
	 * Return the 32-byte seed the key pair is derived from, which is the key's serialized form.
	 */
	public virtual byte[] GetSeed() {
		return Arrays.Clone(seed);
	}

	public virtual byte[] GetEncoded() {
		return GetSeed();
	}

	public virtual HybridKemPublicKeyParameters GetPublicKeyParameters() {
		return publicKey;
	}

	internal virtual MLKemPrivateKeyParameters GetPQKey() {
		return pqKey;
	}

	internal virtual ECPrivateKeyParameters GetTKey() {
		return tKey;
	}
}

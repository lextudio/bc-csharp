namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;

public partial class MLDsaParameters : IPqcParameters {
	public const int TYPE_PURE = 0;

	public const int TYPE_SHA2_512 = 1;

	/*
	 * ML-DSA-44. NIST security category 2 provided the random bit generator used for key
	 * generation and signing has at least 192 bits of security, category 1 otherwise (NIST IR
	 * 8547, Table 3, note 2).
	 */
	public static readonly MLDsaParameters ml_dsa_44 = new MLDsaParameters("ML-DSA-44", 2, TYPE_PURE);

	public static readonly MLDsaParameters ml_dsa_65 = new MLDsaParameters("ML-DSA-65", 3, TYPE_PURE);

	public static readonly MLDsaParameters ml_dsa_87 = new MLDsaParameters("ML-DSA-87", 5, TYPE_PURE);

	public static readonly MLDsaParameters ml_dsa_44_with_sha512 = new MLDsaParameters("ML-DSA-44-WITH-SHA512", 2, TYPE_SHA2_512);

	public static readonly MLDsaParameters ml_dsa_65_with_sha512 = new MLDsaParameters("ML-DSA-65-WITH-SHA512", 3, TYPE_SHA2_512);

	public static readonly MLDsaParameters ml_dsa_87_with_sha512 = new MLDsaParameters("ML-DSA-87-WITH-SHA512", 5, TYPE_SHA2_512);

	private readonly int k;

	private readonly string name;

	private readonly int preHashDigest;

	private MLDsaParameters(string name, int k, int preHashDigest) {
		this.name = name;
		this.k = k;
		this.preHashDigest = preHashDigest;
	}

	public virtual bool IsPreHash {
		get {
			return preHashDigest != TYPE_PURE;
		}
	}

	public virtual int GetType() {
		return preHashDigest;
	}

	public virtual int GetK() {
		return k;
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	/*
	 * Return the NIST security category of this parameter set: 2 for ML-DSA-44, 3 for ML-DSA-65
	 * and 5 for ML-DSA-87 (NIST IR 8547, Table 3). Note that NIST reduces ML-DSA-44 to category 1
	 * when the key or signature was produced with an approved RBG of less than 192 bits of
	 * security (NIST IR 8547, Table 3, note 2).
	 */
	public virtual int GetSecurityCategory() {
		switch (k) {
		case 2:
			return 2;
		case 3:
			return 3;
		default:
			return 5;
		}
	}

	/*
	 * Return the classical security strength of this parameter set: 128 bits for ML-DSA-44, 192
	 * for ML-DSA-65 and 256 for ML-DSA-87 (NIST IR 8547, Table 3).
	 */
	public virtual int GetClassicalSecurityStrength() {
		switch (k) {
		case 2:
			return 128;
		case 3:
			return 192;
		default:
			return 256;
		}
	}
}

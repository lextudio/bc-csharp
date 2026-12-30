namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime;

using Org.BouncyCastle.Sharpen;
using IKemParameters = Org.BouncyCastle.Pqc.Crypto.IKemParameters;

/*
 * NTRU LPRime Parameter Specs
 */
public partial class NtruLPRimeParameters : IKemParameters {
	public static readonly NtruLPRimeParameters ntrulpr653 = new NtruLPRimeParameters("ntrulpr653", 653, 4621, 252, 289, 2175, 113, 2031, 290, 865, 897, 1125, 32);

	public static readonly NtruLPRimeParameters ntrulpr761 = new NtruLPRimeParameters("ntrulpr761", 761, 4591, 250, 292, 2156, 114, 2007, 287, 1007, 1039, 1294, 32);

	public static readonly NtruLPRimeParameters ntrulpr857 = new NtruLPRimeParameters("ntrulpr857", 857, 5167, 281, 329, 2433, 101, 2265, 324, 1152, 1184, 1463, 32);

	public static readonly NtruLPRimeParameters ntrulpr953 = new NtruLPRimeParameters("ntrulpr953", 953, 6343, 345, 404, 2997, 82, 2798, 400, 1317, 1349, 1652, 32);

	public static readonly NtruLPRimeParameters ntrulpr1013 = new NtruLPRimeParameters("ntrulpr1013", 1013, 7177, 392, 450, 3367, 73, 3143, 449, 1423, 1455, 1773, 32);

	public static readonly NtruLPRimeParameters ntrulpr1277 = new NtruLPRimeParameters("ntrulpr1277", 1277, 7879, 429, 502, 3724, 66, 3469, 496, 1815, 1847, 2231, 32);

	private readonly string name;

	private readonly int p;

	private readonly int q;

	private readonly int w;

	private readonly int delta;

	private readonly int tau0;

	private readonly int tau1;

	private readonly int tau2;

	private readonly int tau3;

	private readonly int roundedPolynomialBytes;

	private readonly int publicKeyBytes;

	private readonly int privateKeyBytes;

	private readonly int sharedKeyBytes;

	/*
	 * Construct Parameter set and initialize engine
	 *
	 * @param name                   name of parameter spec
	 * @param p                      p is prime and degree of ring polynomial
	 * @param q                      q is prime and used for irreducible ring polynomial
	 * @param w                      w is a positive integer less than p
	 * @param delta                  delta
	 * @param tau0                   tau0
	 * @param tau1                   tau1
	 * @param tau2                   tau2
	 * @param tau3                   tau3
	 * @param roundedPolynomialBytes roundedPolynomialBytes is bytes taken to represent rounded polynomial
	 * @param publicKeyBytes         Public Key byte length
	 * @param privateKeyBytes        Private Key byte length
	 */
	private NtruLPRimeParameters(string name, int p, int q, int w, int delta, int tau0, int tau1, int tau2, int tau3, int roundedPolynomialBytes, int publicKeyBytes, int privateKeyBytes, int sharedKeyBytes) {
		this.name = name;
		this.p = p;
		this.q = q;
		this.w = w;
		this.delta = delta;
		this.tau0 = tau0;
		this.tau1 = tau1;
		this.tau2 = tau2;
		this.tau3 = tau3;
		this.roundedPolynomialBytes = roundedPolynomialBytes;
		this.publicKeyBytes = publicKeyBytes;
		this.privateKeyBytes = privateKeyBytes;
		this.sharedKeyBytes = sharedKeyBytes;
	}

	public virtual string GetName() {
		return name;
	}

	public virtual int P {
		get {
			return p;
		}
	}

	public virtual int Q {
		get {
			return q;
		}
	}

	public virtual int GetW() {
		return w;
	}

	public virtual int GetDelta() {
		return delta;
	}

	public virtual int GetTau0() {
		return tau0;
	}

	public virtual int GetTau1() {
		return tau1;
	}

	public virtual int GetTau2() {
		return tau2;
	}

	public virtual int GetTau3() {
		return tau3;
	}

	public virtual int GetPublicKeyBytes() {
		return publicKeyBytes;
	}

	public virtual int GetPrivateKeyBytes() {
		return privateKeyBytes;
	}

	public virtual int GetRoundedPolynomialBytes() {
		return roundedPolynomialBytes;
	}

	public virtual int DefaultKeySize {
		get {
			return sharedKeyBytes * 8;
		}
	}

	/*
	 * Return the size in bytes of an encapsulation produced for this parameter set. Kept here so
	 * that a caller holding only a public key - the encapsulating side - derives it from the same
	 * expression NTRULPRimeKEMExtractor uses, rather than repeating it.
	 */
	public virtual int GetEncapsulationLength() {
		return roundedPolynomialBytes + 128 + 32;
	}
}

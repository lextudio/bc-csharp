namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime;

using Org.BouncyCastle.Sharpen;
using IKemParameters = Org.BouncyCastle.Pqc.Crypto.IKemParameters;

/// <summary>NTRU LPRime Parameter Specs</summary>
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

	/// <summary>Construct Parameter set and initialize engine</summary>
	/// <param name="name">name of parameter spec</param>
	/// <param name="p">p is prime and degree of ring polynomial</param>
	/// <param name="q">q is prime and used for irreducible ring polynomial</param>
	/// <param name="w">w is a positive integer less than p</param>
	/// <param name="delta">delta</param>
	/// <param name="tau0">tau0</param>
	/// <param name="tau1">tau1</param>
	/// <param name="tau2">tau2</param>
	/// <param name="tau3">tau3</param>
	/// <param name="roundedPolynomialBytes">roundedPolynomialBytes is bytes taken to represent rounded polynomial</param>
	/// <param name="publicKeyBytes">Public Key byte length</param>
	/// <param name="privateKeyBytes">Private Key byte length</param>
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

	public virtual string Name {
		get {
			return name;
		}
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

	public virtual int W {
		get {
			return w;
		}
	}

	public virtual int Delta {
		get {
			return delta;
		}
	}

	public virtual int Tau0 {
		get {
			return tau0;
		}
	}

	public virtual int Tau1 {
		get {
			return tau1;
		}
	}

	public virtual int Tau2 {
		get {
			return tau2;
		}
	}

	public virtual int Tau3 {
		get {
			return tau3;
		}
	}

	public virtual int PublicKeyBytes {
		get {
			return publicKeyBytes;
		}
	}

	public virtual int PrivateKeyBytes {
		get {
			return privateKeyBytes;
		}
	}

	public virtual int RoundedPolynomialBytes {
		get {
			return roundedPolynomialBytes;
		}
	}

	public virtual int DefaultKeySize {
		get {
			return sharedKeyBytes * 8;
		}
	}

	/// <summary>
	/// Return the size in bytes of an encapsulation produced for this parameter set. Kept here so
	/// that a caller holding only a public key - the encapsulating side - derives it from the same
	/// expression NTRULPRimeKEMExtractor uses, rather than repeating it.
	/// </summary>
	public virtual int EncapsulationLength {
		get {
			return roundedPolynomialBytes + 128 + 32;
		}
	}
}

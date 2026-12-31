namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime;

using Org.BouncyCastle.Sharpen;
using IKemParameters = Org.BouncyCastle.Pqc.Crypto.IKemParameters;

/// <summary>StreamLined NTRU Prime Parameter Specs</summary>
public partial class SNtruPrimeParameters : IKemParameters {
	public static readonly SNtruPrimeParameters sntrup653 = new SNtruPrimeParameters("sntrup653", 653, 4621, 288, 994, 865, 994, 1518, 32);

	public static readonly SNtruPrimeParameters sntrup761 = new SNtruPrimeParameters("sntrup761", 761, 4591, 286, 1158, 1007, 1158, 1763, 32);

	public static readonly SNtruPrimeParameters sntrup857 = new SNtruPrimeParameters("sntrup857", 857, 5167, 322, 1322, 1152, 1322, 1999, 32);

	public static readonly SNtruPrimeParameters sntrup953 = new SNtruPrimeParameters("sntrup953", 953, 6343, 396, 1505, 1317, 1505, 2254, 32);

	public static readonly SNtruPrimeParameters sntrup1013 = new SNtruPrimeParameters("sntrup1013", 1013, 7177, 448, 1623, 1423, 1623, 2417, 32);

	public static readonly SNtruPrimeParameters sntrup1277 = new SNtruPrimeParameters("sntrup1277", 1277, 7879, 492, 2067, 1815, 2067, 3059, 32);

	private readonly string name;

	private readonly int p;

	private readonly int q;

	private readonly int w;

	private readonly int rqPolynomialBytes;

	private readonly int roundedPolynomialBytes;

	private readonly int publicKeyBytes;

	private readonly int privateKeyBytes;

	private readonly int sharedKeyBytes;

	/// <summary>Construct Parameter set and initialize engine</summary>
	/// <param name="name">name of parameter spec</param>
	/// <param name="p">p is prime and degree of ring polynomial</param>
	/// <param name="q">q is prime and used for irreducible ring polynomial</param>
	/// <param name="w">w is a positive integer less than p</param>
	/// <param name="rqPolynomialBytes">rqPolynomialBytes is bytes taken to represent the ring polynomial</param>
	/// <param name="roundedPolynomialBytes">roundedPolynomialBytes is bytes taken to represent rounded polynomial</param>
	/// <param name="publicKeyBytes">Public Key byte length</param>
	/// <param name="privateKeyBytes">Private Key byte length</param>
	private SNtruPrimeParameters(string name, int p, int q, int w, int rqPolynomialBytes, int roundedPolynomialBytes, int publicKeyBytes, int privateKeyBytes, int sharedKeyBytes) {
		this.name = name;
		this.p = p;
		this.q = q;
		this.w = w;
		this.rqPolynomialBytes = rqPolynomialBytes;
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

	public virtual int RqPolynomialBytes {
		get {
			return rqPolynomialBytes;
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
	/// Return the size in bytes of an encapsulation produced for this parameter set, so that the
	/// encapsulating side - which holds only a public key and no extractor - reads it from the same
	/// place SNTRUPrimeKEMExtractor does.
	/// </summary>
	public virtual int EncapsulationLength {
		get {
			return roundedPolynomialBytes + 32;
		}
	}
}

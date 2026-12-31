namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using IKemParameters = Org.BouncyCastle.Crypto.IKemParameters;
using MLKemEngine = Org.BouncyCastle.Crypto.Kems.MLKem.MLKemEngine;

public partial class MLKemParameters : IKemParameters, IPqcParameters {
	public static readonly MLKemParameters ml_kem_512 = new MLKemParameters("ML-KEM-512", 2);

	public static readonly MLKemParameters ml_kem_768 = new MLKemParameters("ML-KEM-768", 3);

	public static readonly MLKemParameters ml_kem_1024 = new MLKemParameters("ML-KEM-1024", 4);

	private readonly string name;

	private readonly int k;

	private MLKemParameters(string name, int k) {
		if (name == null) {
			throw new System.ArgumentNullException(null, "'name' cannot be null");
		}
		this.name = name;
		this.k = k;
	}

	public virtual int K {
		get {
			return k;
		}
	}

	public virtual int EncapsulationLength {
		get {
			return MLKemEngine.GetInstance(this).CipherTextBytes;
		}
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	/// <summary>
	/// Return the NIST security category of this parameter set: 1 for ML-KEM-512, 3 for
	/// ML-KEM-768 and 5 for ML-KEM-1024 (NIST IR 8547, Table 5).
	/// </summary>
	public virtual int SecurityCategory {
		get {
			switch (k) {
			case 2:
				return 1;
			case 3:
				return 3;
			default:
				return 5;
			}
		}
	}

	/// <summary>
	/// Return the classical security strength of this parameter set: 128 bits for ML-KEM-512,
	/// 192 for ML-KEM-768 and 256 for ML-KEM-1024 (NIST IR 8547, Table 5).
	/// </summary>
	public virtual int ClassicalSecurityStrength {
		get {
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

	public virtual int SessionKeySize {
		get {
			return 256;
		}
	}
}

namespace Org.BouncyCastle.Pqc.Crypto.Falcon;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IPqcParameters = Org.BouncyCastle.Crypto.Parameters.IPqcParameters;

public partial class FalconParameters : ICipherParameters, IPqcParameters {
	public static readonly FalconParameters falcon_512 = new FalconParameters("falcon-512", 9, 40);

	public static readonly FalconParameters falcon_1024 = new FalconParameters("falcon-1024", 10, 40);

	private readonly string name;

	private readonly int logn;

	private readonly int nonce_length;

	private FalconParameters(string name, int logn, int nonce_length) {
		if (logn < 1 || logn > 10) {
			throw new System.ArgumentException("Log N degree should be between 1 and 10");
		}
		this.name = name;
		this.logn = logn;
		this.nonce_length = nonce_length;
	}

	public virtual int LogN {
		get {
			return logn;
		}
	}

	public virtual int NonceLength {
		get {
			return nonce_length;
		}
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	/// <summary>
	/// Return the NIST security category claimed for this parameter set in the round 3
	/// submission: 1 for Falcon-512 and 5 for Falcon-1024. FN-DSA (FIPS 206) is still in
	/// development and may carry its own categorisation.
	/// </summary>
	public virtual int SecurityCategory {
		get {
			return (logn <= 9) ? 1 : 5;
		}
	}

	/// <summary>
	/// Return the classical security strength claimed for this parameter set: 128 bits for
	/// Falcon-512 and 256 bits for Falcon-1024.
	/// </summary>
	public virtual int ClassicalSecurityStrength {
		get {
			return (logn <= 9) ? 128 : 256;
		}
	}
}

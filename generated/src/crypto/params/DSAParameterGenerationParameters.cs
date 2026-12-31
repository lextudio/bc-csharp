namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class DsaParameterGenerationParameters {
	public const int DigitalSignatureUsage = 1;

	public const int KeyEstablishmentUsage = 2;

	private readonly int l;

	private readonly int n;

	private readonly int usageIndex;

	private readonly int certainty;

	private readonly SecureRandom random;

	/// <summary>Construct without a usage index, this will do a random construction of G.</summary>
	/// <param name="L">desired length of prime P in bits (the effective key size).</param>
	/// <param name="N">desired length of prime Q in bits.</param>
	/// <param name="certainty">certainty level for prime number generation.</param>
	/// <param name="random">the source of randomness to use.</param>
	public DsaParameterGenerationParameters(int L, int N, int certainty, SecureRandom random) : this(L, N, certainty, random, -1) {
	}

	/// <summary>
	/// Construct for a specific usage index - this has the effect of using verifiable canonical generation of G.
	/// </summary>
	/// <param name="L">desired length of prime P in bits (the effective key size).</param>
	/// <param name="N">desired length of prime Q in bits.</param>
	/// <param name="certainty">certainty level for prime number generation.</param>
	/// <param name="random">the source of randomness to use.</param>
	/// <param name="usageIndex">a valid usage index.</param>
	public DsaParameterGenerationParameters(int L, int N, int certainty, SecureRandom random, int usageIndex) {
		this.l = L;
		this.n = N;
		this.certainty = certainty;
		this.usageIndex = usageIndex;
		this.random = random;
	}

	public virtual int L {
		get {
			return l;
		}
	}

	public virtual int N {
		get {
			return n;
		}
	}

	public virtual int Certainty {
		get {
			return certainty;
		}
	}

	public virtual SecureRandom Random {
		get {
			return random;
		}
	}

	public virtual int UsageIndex {
		get {
			return usageIndex;
		}
	}
}

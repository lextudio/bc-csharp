namespace Org.BouncyCastle.Pqc.Crypto.Bike;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class BikePrivateKeyParameters : BikeKeyParameters {
	// h0
	private byte[] h0;

	// h1
	private byte[] h1;

	// sigma
	private byte[] sigma;

	/// <summary>Constructor.</summary>
	/// <param name="h0">h0</param>
	/// <param name="h1">h1</param>
	/// <param name="sigma">random bytes sigma</param>
	public BikePrivateKeyParameters(BikeParameters bikeParameters, byte[] h0, byte[] h1, byte[] sigma) : base(true, bikeParameters) {
		this.h0 = Arrays.Clone(h0);
		this.h1 = Arrays.Clone(h1);
		this.sigma = Arrays.Clone(sigma);
	}

	public virtual byte[] H0 {
		get {
			return h0;
		}
	}

	public virtual byte[] H1 {
		get {
			return h1;
		}
	}

	public virtual byte[] Sigma {
		get {
			return sigma;
		}
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Concatenate(h0, h1, sigma);
		}
	}
}

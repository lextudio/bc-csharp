namespace Org.BouncyCastle.Pqc.Crypto.Sdith;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class SDitHPublicKeyParameters : AsymmetricKeyParameter {
	private readonly SDitHParameters parameters;

	private readonly byte[] hASeed;

	private readonly byte[] y;

	public SDitHPublicKeyParameters(SDitHParameters parameters, byte[] hASeed, byte[] y) : base(false) {
		if (hASeed == null || y == null) {
			throw new System.ArgumentNullException(null, "hASeed and y must not be null");
		}
		if (hASeed.Length != parameters.SeedSize) {
			throw new System.ArgumentException("hASeed length mismatch");
		}
		if (y.Length != parameters.YSize) {
			throw new System.ArgumentException("y length mismatch");
		}
		this.parameters = parameters;
		this.hASeed = Arrays.Clone(hASeed);
		this.y = Arrays.Clone(y);
	}

	public SDitHPublicKeyParameters(SDitHParameters parameters, byte[] encoded) : base(false) {
		int seedSize = parameters.SeedSize;
		int ySize = parameters.YSize;
		if (encoded.Length != seedSize + ySize) {
			throw new System.ArgumentException("encoded length mismatch");
		}
		this.parameters = parameters;
		this.hASeed = Arrays.CopyOfRange(encoded, 0, seedSize);
		this.y = Arrays.CopyOfRange(encoded, seedSize, encoded.Length);
	}

	public virtual SDitHParameters Parameters {
		get {
			return parameters;
		}
	}

	public virtual byte[] HASeed {
		get {
			return Arrays.Clone(hASeed);
		}
	}

	public virtual byte[] Y {
		get {
			return Arrays.Clone(y);
		}
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Concatenate(hASeed, y);
		}
	}
}

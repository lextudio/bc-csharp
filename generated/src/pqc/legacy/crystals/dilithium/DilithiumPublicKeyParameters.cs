namespace Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class DilithiumPublicKeyParameters : DilithiumKeyParameters {
	internal static byte[] GetEncoded(byte[] rho, byte[] t1) {
		return Arrays.Concatenate(rho, t1);
	}

	internal readonly byte[] rho;

	internal readonly byte[] t1;

	public DilithiumPublicKeyParameters(DilithiumParameters @params, byte[] encoding) : base(false, @params) {
		if (encoding.Length != @params.GetEngine(null).CryptoPublicKeyBytes) {
			throw new System.ArgumentException("'encoding' has invalid length");
		}
		this.rho = Arrays.CopyOfRange(encoding, 0, DilithiumEngine.SeedBytes);
		this.t1 = Arrays.CopyOfRange(encoding, DilithiumEngine.SeedBytes, encoding.Length);
	}

	public DilithiumPublicKeyParameters(DilithiumParameters @params, byte[] rho, byte[] t1) : base(false, @params) {
		this.rho = Arrays.Clone(rho);
		this.t1 = Arrays.Clone(t1);
	}

	public virtual byte[] Encoded {
		get {
			return GetEncoded(rho, t1);
		}
	}

	public virtual byte[] Rho {
		get {
			return Arrays.Clone(rho);
		}
	}

	public virtual byte[] T1 {
		get {
			return Arrays.Clone(t1);
		}
	}
}

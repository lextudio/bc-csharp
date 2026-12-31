namespace Org.BouncyCastle.Pqc.Crypto.Mqom;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class MqomPublicKeyParameters : MqomKeyParameters {
	private readonly byte[] encoded;

	public MqomPublicKeyParameters(MqomParameters @params, byte[] encoded) : base(false, @params) {
		if (encoded == null) {
			throw new System.ArgumentNullException(null, "encoded cannot be null");
		}
		if (encoded.Length != @params.PublicKeySize) {
			throw new System.ArgumentException("public key length wrong for " + @params.Name + ": expected " + @params.PublicKeySize + " bytes, got " + encoded.Length);
		}
		this.encoded = Arrays.Clone(encoded);
	}

	public virtual byte[] GetEncoded() {
		return Arrays.Clone(encoded);
	}

	public virtual byte[] MSeedEq {
		get {
			return Arrays.CopyOfRange(encoded, 0, 2 * GetParameters().SeedSize);
		}
	}

	public virtual byte[] Y {
		get {
			MqomParameters p = GetParameters();
			int off = 2 * p.SeedSize;
			return Arrays.CopyOfRange(encoded, off, encoded.Length);
		}
	}
}

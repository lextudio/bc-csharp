namespace Org.BouncyCastle.Pqc.Crypto.Mqom;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class MqomPublicKeyParameters : MqomKeyParameters {
	private readonly byte[] encoded;

	public MqomPublicKeyParameters(MqomParameters @params, byte[] encoded) : base(false, @params) {
		if (encoded == null) {
			throw new System.ArgumentNullException(null, "encoded cannot be null");
		}
		if (encoded.Length != @params.GetPublicKeySize()) {
			throw new System.ArgumentException("public key length wrong for " + @params.GetName() + ": expected " + @params.GetPublicKeySize() + " bytes, got " + encoded.Length);
		}
		this.encoded = Arrays.Clone(encoded);
	}

	public virtual byte[] GetEncoded() {
		return Arrays.Clone(encoded);
	}

	public virtual byte[] GetMSeedEq() {
		return Arrays.CopyOfRange(encoded, 0, 2 * GetParameters().GetSeedSize());
	}

	public virtual byte[] GetY() {
		MqomParameters p = GetParameters();
		int off = 2 * p.GetSeedSize();
		return Arrays.CopyOfRange(encoded, off, encoded.Length);
	}
}

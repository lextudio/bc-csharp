namespace Org.BouncyCastle.Pqc.Crypto.Mqom;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class MqomPrivateKeyParameters : MqomKeyParameters {
	private readonly byte[] encoded;

	public MqomPrivateKeyParameters(MqomParameters @params, byte[] encoded) : base(true, @params) {
		if (encoded == null) {
			throw new System.ArgumentNullException(null, "encoded cannot be null");
		}
		if (encoded.Length != @params.GetPrivateKeySize()) {
			throw new System.ArgumentException("private key length wrong for " + @params.GetName() + ": expected " + @params.GetPrivateKeySize() + " bytes, got " + encoded.Length);
		}
		this.encoded = Arrays.Clone(encoded);
	}

	public virtual byte[] GetEncoded() {
		return Arrays.Clone(encoded);
	}

	public virtual byte[] GetPublicKey() {
		return Arrays.CopyOfRange(encoded, 0, GetParameters().GetPublicKeySize());
	}

	public virtual byte[] GetX() {
		MqomParameters p = GetParameters();
		int off = p.GetPublicKeySize();
		return Arrays.CopyOfRange(encoded, off, encoded.Length);
	}

	public virtual MqomPublicKeyParameters GetPublicKeyParameters() {
		return new MqomPublicKeyParameters(GetParameters(), GetPublicKey());
	}
}

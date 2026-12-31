namespace Org.BouncyCastle.Pqc.Crypto.Mqom;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class MqomPrivateKeyParameters : MqomKeyParameters {
	private readonly byte[] encoded;

	public MqomPrivateKeyParameters(MqomParameters @params, byte[] encoded) : base(true, @params) {
		if (encoded == null) {
			throw new System.ArgumentNullException(null, "encoded cannot be null");
		}
		if (encoded.Length != @params.PrivateKeySize) {
			throw new System.ArgumentException("private key length wrong for " + @params.Name + ": expected " + @params.PrivateKeySize + " bytes, got " + encoded.Length);
		}
		this.encoded = Arrays.Clone(encoded);
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(encoded);
		}
	}

	public virtual byte[] PublicKey {
		get {
			return Arrays.CopyOfRange(encoded, 0, Parameters.PublicKeySize);
		}
	}

	public virtual byte[] X {
		get {
			MqomParameters p = Parameters;
			int off = p.PublicKeySize;
			return Arrays.CopyOfRange(encoded, off, encoded.Length);
		}
	}

	public virtual MqomPublicKeyParameters PublicKeyParameters {
		get {
			return new MqomPublicKeyParameters(Parameters, PublicKey);
		}
	}
}

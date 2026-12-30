namespace Org.BouncyCastle.Pqc.Crypto.Xwing;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using MLKemParameters = Org.BouncyCastle.Crypto.Parameters.MLKemParameters;
using MLKemPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPublicKeyParameters;
using X25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PublicKeyParameters;

public partial class XWingPublicKeyParameters : XWingKeyParameters {
	private readonly MLKemPublicKeyParameters kybPub;

	private readonly X25519PublicKeyParameters xdhPub;

	internal XWingPublicKeyParameters(AsymmetricKeyParameter kybPub, AsymmetricKeyParameter xdhPub) : base(false) {
		this.kybPub = (MLKemPublicKeyParameters)kybPub;
		this.xdhPub = (X25519PublicKeyParameters)xdhPub;
	}

	public XWingPublicKeyParameters(byte[] encoding) : base(false) {
		// Reject a buffer too short to carry the trailing X25519 key before slicing:
		// a shorter encoding would otherwise produce a negative-length range. The
		// ML-KEM-768 portion length is then enforced by the MLKEMPublicKeyParameters
		// constructor below.
		if (encoding.Length <= X25519PublicKeyParameters.KeySize) {
			throw new System.ArgumentException("'encoding' has invalid length");
		}
		this.kybPub = new MLKemPublicKeyParameters(MLKemParameters.ml_kem_768, Arrays.CopyOfRange(encoding, 0, encoding.Length - X25519PublicKeyParameters.KeySize));
		this.xdhPub = new X25519PublicKeyParameters(encoding, encoding.Length - X25519PublicKeyParameters.KeySize);
	}

	internal virtual MLKemPublicKeyParameters GetKyberPublicKey() {
		return kybPub;
	}

	internal virtual X25519PublicKeyParameters GetXDHPublicKey() {
		return xdhPub;
	}

	public virtual byte[] GetEncoded() {
		return Arrays.Concatenate(kybPub.GetEncoded(), xdhPub.GetEncoded());
	}
}

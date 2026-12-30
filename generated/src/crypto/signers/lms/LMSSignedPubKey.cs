namespace Org.BouncyCastle.Crypto.Signers.Lms;

using Sharpen;
using IEncodable = Org.BouncyCastle.Utilities.IEncodable;
using LmsPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.LmsPublicKeyParameters;

internal partial class LmsSignedPubKey : IEncodable {
	private readonly LmsSignature signature;

	private readonly LmsPublicKeyParameters publicKey;

	public LmsSignedPubKey(LmsSignature signature, LmsPublicKeyParameters publicKey) {
		this.signature = signature;
		this.publicKey = publicKey;
	}

	public virtual LmsSignature GetSignature() {
		return signature;
	}

	public virtual LmsPublicKeyParameters GetPublicKey() {
		return publicKey;
	}

	public override bool Equals(object o) {
		if ((object)this == (object)o) {
			return true;
		}
		if (o == null || this.GetType() != o.GetType()) {
			return false;
		}
		LmsSignedPubKey that = (LmsSignedPubKey)o;
		if (signature != null ? !signature.Equals(that.signature) : that.signature != null) {
			return false;
		}
		return publicKey != null ? publicKey.Equals(that.publicKey) : that.publicKey == null;
	}

	public override int GetHashCode() {
		int result = signature != null ? signature.GetHashCode() : 0;
		result = 31 * result + (publicKey != null ? publicKey.GetHashCode() : 0);
		return result;
	}

	public virtual byte[] GetEncoded() {
		return Composer.Compose().Bytes(signature.GetEncoded()).Bytes(publicKey.GetEncoded()).Build();
	}
}

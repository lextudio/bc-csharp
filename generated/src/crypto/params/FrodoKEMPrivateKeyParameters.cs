namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using FrodoKemEngine = Org.BouncyCastle.Crypto.Kems.Frodo.FrodoKemEngine;

public partial class FrodoKemPrivateKeyParameters : FrodoKemKeyParameters, Destroyable {
	internal readonly byte[] privateKey;

	private readonly int hashCode;

	private volatile bool destroyed;

	public FrodoKemPrivateKeyParameters(FrodoKemParameters @params, byte[] privateKey) : base(true, @params) {
		if (privateKey.Length != FrodoKemEngine.GetInstance(@params).PrivateKeySize) {
			throw new System.ArgumentException("'privateKey' has invalid length");
		}
		this.privateKey = Arrays.Clone(privateKey);
		// the private key is s || pk || S^T || pkh, with s the length of a session key
		this.hashCode = FrodoKemPublicKeyParameters.HashCode(@params, this.privateKey, @params.GetSessionKeySize() / 8);
	}

	/// <summary>Compare this key with another in constant time. A destroyed key is only equal to itself.</summary>
	/// <param name="o">the other object.</param>
	/// <returns>
	/// true if o is a FrodoKEM private key with the same parameter set and encoding, false otherwise.
	/// </returns>
	public override bool Equals(object o) {
		if ((object)o == (object)this) {
			return true;
		}
		if (o is FrodoKemPrivateKeyParameters) {
			FrodoKemPrivateKeyParameters other = (FrodoKemPrivateKeyParameters)o;
			if (destroyed || other.destroyed || GetParameters() != other.GetParameters()) {
				return false;
			}
			return Arrays.ConstantTimeAreEqual(privateKey, other.privateKey);
		}
		return false;
	}

	/// <summary>
	/// Return a hash code from the public seedA embedded in the key, matching the hash code of the corresponding
	/// public key. It is fixed at construction, so it does not change when the key is destroyed.
	/// </summary>
	public override int GetHashCode() {
		return hashCode;
	}

	public virtual byte[] GetEncoded() {
		return CloneWithCheck(privateKey);
	}

	/// <summary>Zeroize the secret key material held by this object.</summary>
	public virtual void Destroy() {
		lock (this) {
			if (!destroyed) {
				destroyed = true;
				Arrays.Clear(privateKey);
			}
		}
	}

	public virtual bool IsDestroyed() {
		return destroyed;
	}

	private byte[] CloneWithCheck(byte[] fieldValue) {
		byte[] rv = Arrays.Clone(fieldValue);
		if (destroyed) {
			throw new System.InvalidOperationException("key destroyed");
		}
		return rv;
	}
}

namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * Base class for an Edwards Curve (EdDSA) Secret Key.
 * This class is used with {@link PublicKeyAlgorithmTags#EDDSA_LEGACY} only and MUST NOT be used with v6 keys.
 * Modern OpenPGP uses dedicated key types:
 * For {@link PublicKeyAlgorithmTags#Ed25519} see {@link Ed25519SecretBCPGKey} instead.
 * For {@link PublicKeyAlgorithmTags#Ed448} see {@link Ed448SecretBCPGKey} instead.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-algorithm-specific-part-for-ed">
 *     OpenPGP - Algorithm-Specific Parts for EdDSALegacy Keys (deprecated)</a>
 */
public partial class EdSecretBcpgKey : BcpgObject, IBcpgKey {
	internal MPInteger x;

	/*
	 * @param in
	 * @throws IOException
	 */
	public EdSecretBcpgKey(BcpgInputStream @in) {
		this.x = new MPInteger(@in);
	}

	/*
	 * @param x
	 */
	public EdSecretBcpgKey(BigInteger x) {
		this.x = new MPInteger(x);
	}

	/*
	 * return "PGP"
	 *
	 * @see BCPGKey#getFormat()
	 */
	public virtual string Format {
		get {
			return "PGP";
		}
	}

	/*
	 * return the standard PGP encoding of the key.
	 *
	 * @see BCPGKey#getEncoded()
	 */
	public override byte[] GetEncoded() {
		return BcpgOutputStream.GetEncodedOrNull(this);
	}

	public override void Encode(BcpgOutputStream @out) {
		@out.WriteObject(x);
	}

	/*
	 * @return x
	 */
	public virtual BigInteger X {
		get {
			return x.Value;
		}
	}
}

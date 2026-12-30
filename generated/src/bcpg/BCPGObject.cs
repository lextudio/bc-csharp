namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using IEncodable = Org.BouncyCastle.Utilities.IEncodable;

/*
 * Base class for a PGP object.
 */
public abstract partial class BcpgObject : IEncodable {
	public virtual byte[] GetEncoded() {
		return BcpgOutputStream.GetEncoded(this);
	}

	public abstract void Encode(BcpgOutputStream @out);
}

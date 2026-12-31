namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using IEncodable = Org.BouncyCastle.Utilities.IEncodable;

/// <summary>Base class for a PGP object.</summary>
public abstract partial class BcpgObject : IEncodable {
	public virtual byte[] GetEncoded() {
		return BcpgOutputStream.GetEncoded(this);
	}

	public abstract void Encode(BcpgOutputStream @out);
}

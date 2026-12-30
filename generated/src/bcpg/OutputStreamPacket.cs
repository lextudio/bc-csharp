namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/*
 * @deprecated Will be removed
 */
public abstract partial class OutputStreamPacket {
	protected BcpgOutputStream @out;

	public OutputStreamPacket(BcpgOutputStream @out) {
		this.@out = @out;
	}

	public abstract BcpgOutputStream Open();

	public abstract void Close();
}
